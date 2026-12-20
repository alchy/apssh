// @component apchat_store_v2
// @purpose   Implementace ChatStoreV2 (SQLite 3 nad AeadVfs) a BlobStoreV2 (48 KiB chunked AES-256-GCM).
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    worker
#include <apchat/v2/fs_utf8_v2.h>
#include <apchat/v2/store.h>
#include <apchat/v2/vfs_aead.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <system_error>

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace apchat::v2 {
namespace {

namespace fs = std::filesystem;

constexpr char kBlobKeyInfoPrefix[]   = "apchat-blob/2";
constexpr char kBlobChunkAadPrefix[]  = "apchat-blob-chunk/2";

void writeBe64(uint8_t* dst, uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

std::string toHex(ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

Error sqliteError(int rc, sqlite3* db, const char* ctx) {
    (void)db;
    const int base_rc = rc & 0xFF;
    ErrorCode code = ErrorCode::Io;
    const char* status_name = "io_error";
    if (base_rc == SQLITE_CORRUPT || base_rc == SQLITE_NOTADB) {
        code = ErrorCode::VerificationFailed;
        status_name = "corrupt";
    } else if (base_rc == SQLITE_BUSY || base_rc == SQLITE_LOCKED) {
        code = ErrorCode::Busy;
        status_name = "busy";
    } else if (base_rc == SQLITE_CONSTRAINT || base_rc == SQLITE_MISUSE || base_rc == SQLITE_RANGE) {
        code = ErrorCode::InvalidArgument;
        status_name = "constraint";
    } else if (base_rc == SQLITE_NOMEM) {
        code = ErrorCode::Internal;
        status_name = "out_of_memory";
    } else if (base_rc == SQLITE_FULL) {
        code = ErrorCode::Io;
        status_name = "storage_full";
    } else if (base_rc == SQLITE_READONLY) {
        code = ErrorCode::Io;
        status_name = "readonly";
    }
    // Nikdy nevracime surovy sqlite3_errmsg(db), aby neunikaly cesty k souborum ani fragmenty SQL.
    std::string msg = ctx ? std::string(ctx) : std::string("sqlite");
    msg += ": ";
    msg += status_name;
    return makeError(code, std::move(msg));
}

void configureHardenedSqlite(sqlite3* db) noexcept {
    if (db == nullptr) return;
    (void)sqlite3_busy_timeout(db, 5000);
    int applied = 0;
#if defined(SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION)
    (void)sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, &applied);
#endif
#if defined(SQLITE_DBCONFIG_DEFENSIVE)
    (void)sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, &applied);
#endif
#if defined(SQLITE_DBCONFIG_TRUSTED_SCHEMA)
    (void)sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, &applied);
#endif
}

struct StmtDeleter {
    void operator()(sqlite3_stmt* s) const noexcept {
        if (s != nullptr) {
            sqlite3_finalize(s);
        }
    }
};
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

Result<StmtPtr> prepareStmt(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    if (rc != SQLITE_OK) {
        return sqliteError(rc, db, "sqlite3_prepare_v2");
    }
    return StmtPtr(raw);
}

Status execSql(sqlite3* db, const char* sql) {
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
    if (errmsg != nullptr) {
        sqlite3_free(errmsg);
    }
    if (rc != SQLITE_OK) {
        return sqliteError(rc, db, "sqlite3_exec");
    }
    return okStatus();
}

int bindBlob(sqlite3_stmt* stmt, int idx, ByteView data) {
    return sqlite3_bind_blob(stmt, idx, data.empty() ? "" : reinterpret_cast<const void*>(data.data()),
                             static_cast<int>(data.size()), SQLITE_TRANSIENT);
}

int bindText(sqlite3_stmt* stmt, int idx, std::string_view text) {
    return sqlite3_bind_text(stmt, idx, text.empty() ? "" : text.data(), static_cast<int>(text.size()),
                             SQLITE_TRANSIENT);
}

template <size_t N>
bool readFixedBlob(sqlite3_stmt* stmt, int col, std::array<uint8_t, N>& out) {
    if (sqlite3_column_type(stmt, col) != SQLITE_BLOB) return false;
    const int bytes = sqlite3_column_bytes(stmt, col);
    if (bytes != static_cast<int>(N)) return false;
    const void* ptr = sqlite3_column_blob(stmt, col);
    if (ptr == nullptr && N > 0) return false;
    if (N > 0) std::memcpy(out.data(), ptr, N);
    return true;
}

std::vector<uint8_t> readVarBlob(sqlite3_stmt* stmt, int col) {
    const int bytes = sqlite3_column_bytes(stmt, col);
    if (bytes <= 0) return {};
    const auto* ptr = static_cast<const uint8_t*>(sqlite3_column_blob(stmt, col));
    if (ptr == nullptr) return {};
    return std::vector<uint8_t>(ptr, ptr + bytes);
}

std::string readText(sqlite3_stmt* stmt, int col) {
    const unsigned char* ptr = sqlite3_column_text(stmt, col);
    const int bytes = sqlite3_column_bytes(stmt, col);
    if (ptr == nullptr || bytes <= 0) return {};
    return std::string(reinterpret_cast<const char*>(ptr), static_cast<size_t>(bytes));
}

constexpr const char* kSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS conversations (
    conv_id         BLOB PRIMARY KEY,
    kind            INTEGER NOT NULL,
    title           TEXT NOT NULL DEFAULT '',
    peer_user_fp    BLOB,
    archived        INTEGER NOT NULL DEFAULT 0,
    unread_count    INTEGER NOT NULL DEFAULT 0,
    last_sent_at_ms INTEGER NOT NULL DEFAULT 0,
    muted_until_ms  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
    conv_id          BLOB NOT NULL,
    origin_device_id BLOB NOT NULL,
    stream           BLOB NOT NULL,
    seq              INTEGER NOT NULL,
    sent_at_ms       INTEGER NOT NULL,
    received_at_ms   INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    roster_ver       INTEGER NOT NULL DEFAULT 0,
    payload_cbor     BLOB NOT NULL,
    sig              BLOB NOT NULL,
    PRIMARY KEY (conv_id, origin_device_id, stream, seq)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_messages_history
    ON messages (conv_id, sent_at_ms DESC, origin_device_id DESC, stream DESC, seq DESC);

CREATE INDEX IF NOT EXISTS idx_messages_author
    ON messages (origin_device_id);

CREATE TABLE IF NOT EXISTS streams_have (
    conv_id          BLOB NOT NULL,
    origin_device_id BLOB NOT NULL,
    stream           BLOB NOT NULL,
    have_seq         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conv_id, origin_device_id, stream)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS peer_have (
    conv_id          BLOB NOT NULL,
    peer_device_id   BLOB NOT NULL,
    origin_device_id BLOB NOT NULL,
    stream           BLOB NOT NULL,
    have_seq         INTEGER NOT NULL DEFAULT 0,
    read_seq         INTEGER NOT NULL DEFAULT 0,
    read_at_ms       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conv_id, peer_device_id, origin_device_id, stream)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS contacts (
    user_fp            BLOB PRIMARY KEY,
    display_name       TEXT NOT NULL DEFAULT '',
    nickname           TEXT NOT NULL DEFAULT '',
    company            TEXT NOT NULL DEFAULT '',
    email              TEXT NOT NULL DEFAULT '',
    phone              TEXT NOT NULL DEFAULT '',
    key_verified       INTEGER NOT NULL DEFAULT 0,
    visibility         TEXT NOT NULL DEFAULT 'visible' CHECK (visibility IN ('visible', 'invisible')),
    notify_online      INTEGER NOT NULL DEFAULT 0,
    blocked            INTEGER NOT NULL DEFAULT 0,
    last_seen_ms       INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL DEFAULT 0,
    updated_at_ms      INTEGER NOT NULL DEFAULT 0,
    user_public_key    BLOB NOT NULL DEFAULT X'',
    signed_device_list BLOB NOT NULL DEFAULT X''
);

CREATE TABLE IF NOT EXISTS contact_devices (
    user_fp            BLOB NOT NULL,
    device_id          BLOB NOT NULL,
    signing_public_key BLOB NOT NULL,
    PRIMARY KEY (user_fp, device_id),
    FOREIGN KEY (user_fp) REFERENCES contacts(user_fp) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS contact_attr_defs (
    attr_key      TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    value_type    TEXT NOT NULL DEFAULT 'text',
    sort_order    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS contact_attr_values (
    user_fp       BLOB NOT NULL,
    attr_key      TEXT NOT NULL,
    value         TEXT NOT NULL,
    PRIMARY KEY (user_fp, attr_key),
    FOREIGN KEY (user_fp) REFERENCES contacts(user_fp) ON DELETE CASCADE,
    FOREIGN KEY (attr_key) REFERENCES contact_attr_defs(attr_key) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS scratchpads (
    conv_id                BLOB NOT NULL,
    pad_id                 BLOB NOT NULL,
    title                  TEXT NOT NULL DEFAULT '',
    text                   TEXT NOT NULL DEFAULT '',
    version_counter        INTEGER NOT NULL DEFAULT 0,
    parent_counter         INTEGER NOT NULL DEFAULT 0,
    origin_device_id       BLOB NOT NULL,
    title_clock            INTEGER NOT NULL DEFAULT 0,
    title_parent_clock     INTEGER NOT NULL DEFAULT 0,
    title_actor            BLOB NOT NULL DEFAULT X'',
    body_clock             INTEGER NOT NULL DEFAULT 0,
    body_parent_clock      INTEGER NOT NULL DEFAULT 0,
    body_actor             BLOB NOT NULL DEFAULT X'',
    checklist_clock        INTEGER NOT NULL DEFAULT 0,
    checklist_parent_clock INTEGER NOT NULL DEFAULT 0,
    checklist_actor        BLOB NOT NULL DEFAULT X'',
    updated_at_ms          INTEGER NOT NULL DEFAULT 0,
    deleted                INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conv_id, pad_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS scratchpad_revisions (
    rev_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    conv_id            BLOB NOT NULL,
    pad_id             BLOB NOT NULL,
    version_counter    INTEGER NOT NULL,
    parent_counter     INTEGER NOT NULL,
    origin_device_id   BLOB NOT NULL,
    title              TEXT NOT NULL,
    text               TEXT NOT NULL,
    updated_at_ms      INTEGER NOT NULL,
    is_conflict_backup INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_scratchpad_revs_pad
    ON scratchpad_revisions (conv_id, pad_id, rev_id DESC);

CREATE TABLE IF NOT EXISTS groups (
    group_id       BLOB PRIMARY KEY,
    latest_version INTEGER NOT NULL DEFAULT 0,
    name           TEXT NOT NULL DEFAULT '',
    updated_at_ms  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS group_roster_history (
    group_id    BLOB NOT NULL,
    version     INTEGER NOT NULL,
    roster_hash BLOB NOT NULL,
    roster_cbor BLOB NOT NULL,
    PRIMARY KEY (group_id, version)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS blobs_meta (
    blob_id     BLOB PRIMARY KEY,
    sha256      BLOB NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    media_kind  TEXT NOT NULL DEFAULT '',
    mime        TEXT NOT NULL DEFAULT '',
    filename    TEXT NOT NULL DEFAULT '',
    mode        TEXT NOT NULL DEFAULT 'direct',
    state       TEXT NOT NULL DEFAULT 'pending',
    bytes_done  INTEGER NOT NULL DEFAULT 0,
    ref_count   INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS reminders (
    conversation_id      BLOB NOT NULL,
    id                   BLOB NOT NULL,
    title                TEXT NOT NULL DEFAULT '',
    state                TEXT NOT NULL,
    fire_at_ms           INTEGER NOT NULL,
    repeat_weekdays_mask INTEGER NOT NULL DEFAULT 0,
    base_time_of_day_ms  INTEGER NOT NULL DEFAULT 0,
    snoozed_until_ms     INTEGER NOT NULL DEFAULT 0,
    created_at_ms        INTEGER NOT NULL DEFAULT 0,
    updated_at_ms        INTEGER NOT NULL DEFAULT 0,
    sender_user_fp       BLOB NOT NULL,
    PRIMARY KEY (conversation_id, id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_reminders_conv_fire
    ON reminders (conversation_id, fire_at_ms ASC);

CREATE INDEX IF NOT EXISTS idx_conversations_list
    ON conversations (archived, last_sent_at_ms DESC, conv_id ASC);

CREATE INDEX IF NOT EXISTS idx_peer_have_peer
    ON peer_have (peer_device_id, conv_id);

CREATE TABLE IF NOT EXISTS store_totals (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    total_messages INTEGER NOT NULL DEFAULT 0,
    total_bytes    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS conv_usage (
    conv_id       BLOB PRIMARY KEY,
    message_count INTEGER NOT NULL DEFAULT 0,
    bytes_used    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS author_usage (
    origin_device_id BLOB PRIMARY KEY,
    message_count    INTEGER NOT NULL DEFAULT 0,
    bytes_used       INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS account_identity (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    user_id               TEXT NOT NULL DEFAULT '',
    user_fp               BLOB NOT NULL,
    user_public_key       BLOB NOT NULL DEFAULT X'',
    signed_device_list    BLOB NOT NULL DEFAULT X'',
    primary_relay         TEXT NOT NULL DEFAULT '',
    primary_service_key   BLOB NOT NULL DEFAULT X'',
    secondary_relay_host  TEXT NOT NULL DEFAULT '',
    secondary_service_key BLOB NOT NULL DEFAULT X''
);

CREATE TABLE IF NOT EXISTS app_settings (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    is_invisible             INTEGER NOT NULL DEFAULT 0,
    is_sleep                 INTEGER NOT NULL DEFAULT 0,
    theme_mode               TEXT NOT NULL DEFAULT 'system',
    palette                  TEXT NOT NULL DEFAULT 'default',
    wallpaper                TEXT NOT NULL DEFAULT '',
    surface_alpha            REAL NOT NULL DEFAULT 1.0,
    lock_screen_privacy      TEXT NOT NULL DEFAULT 'name_only',
    notification_sounds_json TEXT NOT NULL DEFAULT '{}',
    exif_strip               INTEGER NOT NULL DEFAULT 1
);
)SQL";

// RAII wrapper nad std::FILE*.
struct FileGuard {
    std::FILE* fp = nullptr;
    ~FileGuard() {
        if (fp != nullptr) {
            std::fclose(fp);
        }
    }
    FileGuard() = default;
    explicit FileGuard(std::FILE* f) noexcept : fp(f) {}
    FileGuard(const FileGuard&) = delete;
    FileGuard& operator=(const FileGuard&) = delete;
};

struct ScopedZeroSecret {
    crypto::SecretBytes& buf;
    explicit ScopedZeroSecret(crypto::SecretBytes& b) noexcept : buf(b) {}
    ~ScopedZeroSecret() noexcept {
        if (!buf.empty()) {
            crypto::secureZero(buf.data(), buf.size());
        }
    }
    ScopedZeroSecret(const ScopedZeroSecret&) = delete;
    ScopedZeroSecret& operator=(const ScopedZeroSecret&) = delete;
};

int seekFile(std::FILE* fp, uint64_t offset) noexcept {
#if defined(_WIN32)
    return _fseeki64(fp, static_cast<__int64>(offset), SEEK_SET);
#else
    return fseeko(fp, static_cast<off_t>(offset), SEEK_SET);
#endif
}

std::FILE* fopenPath(const fs::path& path, const char* mode) noexcept {
#if defined(_WIN32)
    std::wstring wmode;
    for (const char* p = mode; p != nullptr && *p != '\0'; ++p) {
        wmode.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*p)));
    }
    return _wfopen(path.c_str(), wmode.c_str());
#else
    return std::fopen(path.c_str(), mode);
#endif
}

std::FILE* fopenUtf8(const std::string& utf8_path, const char* mode) noexcept {
    return fopenPath(v2Utf8Path(utf8_path), mode);
}

// Bezpecne prepsani souboru (hlavicka + obsah) nahodnymi bajty a nulami pred smazanim (s kontrolou chyb).
Status cryptoShredFileChecked(const fs::path& path) {
    std::error_code ec;
    if (!fs::exists(path, ec)) {
        if (ec) {
            return makeError(ErrorCode::Io, "ChatStoreV2: failed to stat path during crypto-shred");
        }
        return okStatus();
    }
    Status first_err = okStatus();
    auto recordErr = [&](Error err) {
        if (first_err.ok()) first_err = std::move(err);
    };

    if (fs::is_regular_file(path, ec)) {
        const uint64_t fsize = fs::file_size(path, ec);
        if (ec) {
            recordErr(makeError(ErrorCode::Io, "ChatStoreV2: failed to read file size during crypto-shred"));
        } else if (fsize > 0) {
            FileGuard fg(fopenPath(path, "r+b"));
            if (fg.fp == nullptr) {
                recordErr(makeError(ErrorCode::Io, "ChatStoreV2: failed to open file for crypto-shred overwrite"));
            } else {
                constexpr size_t kBuf = 4096;
                std::array<uint8_t, kBuf> buf{};
                const uint64_t rand_limit = std::min<uint64_t>(fsize, 64ull * 1024);
                if (seekFile(fg.fp, 0) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: seek failed during crypto-shred"));
                }
                uint64_t pos = 0;
                while (pos < fsize) {
                    const size_t chunk = static_cast<size_t>(std::min<uint64_t>(kBuf, fsize - pos));
                    if (pos < rand_limit) {
                        Status rng_st = crypto::randomBytes(std::span<uint8_t>(buf.data(), chunk));
                        if (!rng_st.ok()) recordErr(std::move(rng_st));
                    } else {
                        std::memset(buf.data(), 0, chunk);
                    }
                    if (std::fwrite(buf.data(), 1, chunk, fg.fp) != chunk) {
                        recordErr(makeError(ErrorCode::Io, "ChatStoreV2: overwrite pass 1 failed during crypto-shred"));
                        break;
                    }
                    pos += chunk;
                }
                if (std::fflush(fg.fp) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: fflush pass 1 failed during crypto-shred"));
                }
#if !defined(_WIN32)
                if (::fsync(fileno(fg.fp)) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: fsync pass 1 failed during crypto-shred"));
                }
#endif
                if (seekFile(fg.fp, 0) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: seek pass 2 failed during crypto-shred"));
                }
                std::memset(buf.data(), 0, kBuf);
                pos = 0;
                while (pos < rand_limit) {
                    const size_t chunk = static_cast<size_t>(std::min<uint64_t>(kBuf, rand_limit - pos));
                    if (std::fwrite(buf.data(), 1, chunk, fg.fp) != chunk) {
                        recordErr(makeError(ErrorCode::Io, "ChatStoreV2: overwrite pass 2 failed during crypto-shred"));
                        break;
                    }
                    pos += chunk;
                }
                if (std::fflush(fg.fp) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: fflush pass 2 failed during crypto-shred"));
                }
#if !defined(_WIN32)
                if (::fsync(fileno(fg.fp)) != 0) {
                    recordErr(makeError(ErrorCode::Io, "ChatStoreV2: fsync pass 2 failed during crypto-shred"));
                }
#endif
                crypto::secureZero(buf.data(), buf.size());
            }
        }
    } else if (ec) {
        recordErr(makeError(ErrorCode::Io, "ChatStoreV2: failed to check file type during crypto-shred"));
    }

    ec.clear();
    fs::remove(path, ec);
    if (ec) {
        recordErr(makeError(ErrorCode::Io, "ChatStoreV2: failed to unlink file after crypto-shred"));
    } else if (fs::exists(path, ec)) {
        recordErr(makeError(ErrorCode::Io, "ChatStoreV2: file still exists after crypto-shred"));
    }
    return first_err;
}

bool parseHexBytePair(char hi, char lo, uint8_t& out) noexcept {
    auto val = [](char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    const int h = val(hi);
    const int l = val(lo);
    if (h < 0 || l < 0) return false;
    out = static_cast<uint8_t>((h << 4) | l);
    return true;
}

Result<uint64_t> fileSizeOf(std::FILE* fp) {
#if defined(_WIN32)
    if (_fseeki64(fp, 0, SEEK_END) != 0) return makeError(ErrorCode::Io, "BlobStoreV2: seek end failed");
    const __int64 pos = _ftelli64(fp);
#else
    if (fseeko(fp, 0, SEEK_END) != 0) return makeError(ErrorCode::Io, "BlobStoreV2: seek end failed");
    const off_t pos = ftello(fp);
#endif
    if (pos < 0) return makeError(ErrorCode::Io, "BlobStoreV2: tell failed");
    return static_cast<uint64_t>(pos);
}

void syncAndRestrict(std::FILE* fp, const std::string& path) noexcept {
    if (fp != nullptr) {
        std::fflush(fp);
#if !defined(_WIN32)
        (void)::fsync(fileno(fp));
        (void)::chmod(path.c_str(), 0600);
#else
        (void)path;
#endif
    }
}

Result<crypto::SecretBytes> deriveBlobKey(ByteView master_key, const BlobId& blob_id) {
    std::vector<uint8_t> info;
    info.reserve(sizeof(kBlobKeyInfoPrefix) - 1 + blob_id.size());
    info.insert(info.end(), kBlobKeyInfoPrefix, kBlobKeyInfoPrefix + (sizeof(kBlobKeyInfoPrefix) - 1));
    info.insert(info.end(), blob_id.begin(), blob_id.end());
    return crypto::hkdfSha256(ByteView{}, master_key, info, crypto::kAeadKeySize);
}

std::vector<uint8_t> makeBlobChunkAad(const BlobId& blob_id, uint64_t chunk_idx, bool is_final) {
    constexpr size_t kPrefixLen = sizeof(kBlobChunkAadPrefix) - 1;
    std::vector<uint8_t> aad(kPrefixLen + blob_id.size() + 8 + 1);
    std::memcpy(aad.data(), kBlobChunkAadPrefix, kPrefixLen);
    std::memcpy(aad.data() + kPrefixLen, blob_id.data(), blob_id.size());
    writeBe64(aad.data() + kPrefixLen + blob_id.size(), chunk_idx);
    aad[kPrefixLen + blob_id.size() + 8] = is_final ? 0x01u : 0x00u;
    return aad;
}

struct BlobLayout {
    uint64_t last_chunk_idx   = 0;
    size_t   last_phys_len    = 0;
    uint64_t total_plain_size = 0;
};

Result<BlobLayout> parseBlobLayout(uint64_t phys_size) {
    constexpr size_t kMinChunkEnc = kBlobChunkNonceBytes + kBlobChunkTagBytes;  // 28 B
    if (phys_size < kMinChunkEnc) {
        return makeError(ErrorCode::VerificationFailed, "BlobStoreV2: truncated encrypted blob");
    }
    const uint64_t last_idx      = (phys_size - 1) / kBlobChunkEncBytes;
    const uint64_t last_phys_u64 = phys_size - last_idx * kBlobChunkEncBytes;
    if (last_phys_u64 < kMinChunkEnc || last_phys_u64 > kBlobChunkEncBytes) {
        return makeError(ErrorCode::VerificationFailed, "BlobStoreV2: invalid final chunk size");
    }
    const size_t   last_phys_len  = static_cast<size_t>(last_phys_u64);
    const uint64_t last_plain_len = last_phys_len - kMinChunkEnc;
    const uint64_t total_plain    = last_idx * kBlobChunkPlainBytes + last_plain_len;
    return BlobLayout{last_idx, last_phys_len, total_plain};
}

}  // namespace

const char* contactVisibilityName(ContactVisibility vis) noexcept {
    switch (vis) {
        case ContactVisibility::Visible:   return "visible";
        case ContactVisibility::Invisible: return "invisible";
    }
    return "visible";
}

std::optional<ContactVisibility> parseContactVisibility(std::string_view name) noexcept {
    if (name == "visible") return ContactVisibility::Visible;
    if (name == "invisible") return ContactVisibility::Invisible;
    return std::nullopt;
}

// =================================================================================================
// ChatStoreV2
// =================================================================================================

struct ChatStoreV2::Impl {
    std::string              db_path;
    StoreQuotaConfig         quota;
    std::unique_ptr<AeadVfs> vfs;
    sqlite3*                 db = nullptr;

    ~Impl() {
        closeDb();
    }

    void closeDb() noexcept {
        if (db != nullptr) {
            (void)sqlite3_db_release_memory(db);
            (void)sqlite3_close_v2(db);
            db = nullptr;
        }
    }

    Status openDb() {
        if (db != nullptr) return okStatus();

        std::error_code ec;
        const fs::path p = v2Utf8Path(db_path);
        if (p.has_parent_path() && !p.parent_path().empty()) {
            fs::create_directories(p.parent_path(), ec);
            if (ec) {
                return makeError(ErrorCode::Io, "ChatStoreV2: cannot create db parent directory");
            }
        }

        const int rc = sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                                       vfs->vfsName());
        if (rc != SQLITE_OK) {
            Error err = sqliteError(rc, db, "sqlite3_open_v2");
            closeDb();
            return err;
        }
        configureHardenedSqlite(db);

        // Vynucene PRAGMA nastaveni (4 KiB stranky, RAM temp, 4 MB cache, FULL sync, sifrovany journal).
        const char* pragmas[] = {
            "PRAGMA page_size = 4096;",
            "PRAGMA temp_store = MEMORY;",
            "PRAGMA cache_size = -4000;",
            "PRAGMA synchronous = FULL;",
            "PRAGMA journal_mode = DELETE;",
            "PRAGMA foreign_keys = ON;",
        };
        for (const char* p_sql : pragmas) {
            Status st = execSql(db, p_sql);
            if (!st.ok()) {
                closeDb();
                return st;
            }
        }

        Status schema_st = execSql(db, kSchemaSql);
        if (!schema_st.ok()) {
            closeDb();
            return schema_st;
        }

        // Dopredna migrace pro existujici DB bez sloupcu conversations.muted_until_ms.
        {
            auto info_res = prepareStmt(db, "PRAGMA table_info(conversations);");
            if (!info_res.ok()) {
                closeDb();
                return info_res.error();
            }
            bool has_muted_until = false;
            sqlite3_stmt* s = info_res.value().get();
            while (sqlite3_step(s) == SQLITE_ROW) {
                if (readText(s, 1) == "muted_until_ms") has_muted_until = true;
            }
            info_res.value().reset();
            if (!has_muted_until) {
                Status mig_st = execSql(db, "ALTER TABLE conversations ADD COLUMN muted_until_ms INTEGER NOT NULL DEFAULT 0;");
                if (!mig_st.ok()) {
                    closeDb();
                    return mig_st;
                }
            }
        }

        // Dopredna migrace pro existujici DB bez rozsirenych sloupcu contacts.
        {
            auto info_res = prepareStmt(db, "PRAGMA table_info(contacts);");
            if (!info_res.ok()) {
                closeDb();
                return info_res.error();
            }
            bool has_blocked            = false;
            bool has_user_public_key    = false;
            bool has_signed_device_list = false;
            bool has_nickname           = false;
            bool has_company            = false;
            bool has_email              = false;
            bool has_phone              = false;
            bool has_key_verified       = false;
            sqlite3_stmt* s = info_res.value().get();
            while (sqlite3_step(s) == SQLITE_ROW) {
                const std::string col_name = readText(s, 1);
                if (col_name == "blocked") has_blocked = true;
                else if (col_name == "user_public_key") has_user_public_key = true;
                else if (col_name == "signed_device_list") has_signed_device_list = true;
                else if (col_name == "nickname") has_nickname = true;
                else if (col_name == "company") has_company = true;
                else if (col_name == "email") has_email = true;
                else if (col_name == "phone") has_phone = true;
                else if (col_name == "key_verified") has_key_verified = true;
            }
            info_res.value().reset();
            auto addCol = [&](bool exists, const char* sql) -> Status {
                if (exists) return okStatus();
                return execSql(db, sql);
            };
            const Status migs[] = {
                addCol(has_blocked, "ALTER TABLE contacts ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_user_public_key, "ALTER TABLE contacts ADD COLUMN user_public_key BLOB NOT NULL DEFAULT X'';"),
                addCol(has_signed_device_list, "ALTER TABLE contacts ADD COLUMN signed_device_list BLOB NOT NULL DEFAULT X'';"),
                addCol(has_nickname, "ALTER TABLE contacts ADD COLUMN nickname TEXT NOT NULL DEFAULT '';"),
                addCol(has_company, "ALTER TABLE contacts ADD COLUMN company TEXT NOT NULL DEFAULT '';"),
                addCol(has_email, "ALTER TABLE contacts ADD COLUMN email TEXT NOT NULL DEFAULT '';"),
                addCol(has_phone, "ALTER TABLE contacts ADD COLUMN phone TEXT NOT NULL DEFAULT '';"),
                addCol(has_key_verified, "ALTER TABLE contacts ADD COLUMN key_verified INTEGER NOT NULL DEFAULT 0;"),
            };
            for (const Status& ms : migs) {
                if (!ms.ok()) {
                    closeDb();
                    return ms;
                }
            }
        }

        // Dopredna migrace pro scratchpads: ulozeni vsech 3 per-field LWW LamportVersion registru.
        {
            auto info_res = prepareStmt(db, "PRAGMA table_info(scratchpads);");
            if (!info_res.ok()) {
                closeDb();
                return info_res.error();
            }
            bool has_title_clock            = false;
            bool has_title_parent_clock     = false;
            bool has_title_actor            = false;
            bool has_body_clock             = false;
            bool has_body_parent_clock      = false;
            bool has_body_actor             = false;
            bool has_checklist_clock        = false;
            bool has_checklist_parent_clock = false;
            bool has_checklist_actor        = false;
            sqlite3_stmt* s = info_res.value().get();
            while (sqlite3_step(s) == SQLITE_ROW) {
                const std::string col_name = readText(s, 1);
                if (col_name == "title_clock") has_title_clock = true;
                else if (col_name == "title_parent_clock") has_title_parent_clock = true;
                else if (col_name == "title_actor") has_title_actor = true;
                else if (col_name == "body_clock") has_body_clock = true;
                else if (col_name == "body_parent_clock") has_body_parent_clock = true;
                else if (col_name == "body_actor") has_body_actor = true;
                else if (col_name == "checklist_clock") has_checklist_clock = true;
                else if (col_name == "checklist_parent_clock") has_checklist_parent_clock = true;
                else if (col_name == "checklist_actor") has_checklist_actor = true;
            }
            info_res.value().reset();
            auto addCol = [&](bool exists, const char* sql) -> Status {
                if (exists) return okStatus();
                return execSql(db, sql);
            };
            const Status pad_migs[] = {
                addCol(has_title_clock, "ALTER TABLE scratchpads ADD COLUMN title_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_title_parent_clock, "ALTER TABLE scratchpads ADD COLUMN title_parent_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_title_actor, "ALTER TABLE scratchpads ADD COLUMN title_actor BLOB NOT NULL DEFAULT X'';"),
                addCol(has_body_clock, "ALTER TABLE scratchpads ADD COLUMN body_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_body_parent_clock, "ALTER TABLE scratchpads ADD COLUMN body_parent_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_body_actor, "ALTER TABLE scratchpads ADD COLUMN body_actor BLOB NOT NULL DEFAULT X'';"),
                addCol(has_checklist_clock, "ALTER TABLE scratchpads ADD COLUMN checklist_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_checklist_parent_clock, "ALTER TABLE scratchpads ADD COLUMN checklist_parent_clock INTEGER NOT NULL DEFAULT 0;"),
                addCol(has_checklist_actor, "ALTER TABLE scratchpads ADD COLUMN checklist_actor BLOB NOT NULL DEFAULT X'';"),
            };
            for (const Status& ms : pad_migs) {
                if (!ms.ok()) {
                    closeDb();
                    return ms;
                }
            }
        }

        // Dopredna migrace pro reminders: slozity primarni klic PRIMARY KEY (conversation_id, id).
        {
            auto info_res = prepareStmt(db, "PRAGMA table_info(reminders);");
            if (!info_res.ok()) {
                closeDb();
                return info_res.error();
            }
            int conv_pk = 0;
            int id_pk   = 0;
            sqlite3_stmt* s = info_res.value().get();
            while (sqlite3_step(s) == SQLITE_ROW) {
                const std::string col_name = readText(s, 1);
                const int pk_idx = sqlite3_column_int(s, 5);
                if (col_name == "conversation_id") conv_pk = pk_idx;
                else if (col_name == "id") id_pk = pk_idx;
            }
            info_res.value().reset();
            if (conv_pk != 1 || id_pk != 2) {
                Status rem_mig = execSql(db,
                    "BEGIN IMMEDIATE;"
                    "CREATE TABLE reminders_v2_mig ("
                    "    conversation_id      BLOB NOT NULL,"
                    "    id                   BLOB NOT NULL,"
                    "    title                TEXT NOT NULL DEFAULT '',"
                    "    state                TEXT NOT NULL,"
                    "    fire_at_ms           INTEGER NOT NULL,"
                    "    repeat_weekdays_mask INTEGER NOT NULL DEFAULT 0,"
                    "    base_time_of_day_ms  INTEGER NOT NULL DEFAULT 0,"
                    "    snoozed_until_ms     INTEGER NOT NULL DEFAULT 0,"
                    "    created_at_ms        INTEGER NOT NULL DEFAULT 0,"
                    "    updated_at_ms        INTEGER NOT NULL DEFAULT 0,"
                    "    sender_user_fp       BLOB NOT NULL,"
                    "    PRIMARY KEY (conversation_id, id)"
                    ") WITHOUT ROWID;"
                    "INSERT OR REPLACE INTO reminders_v2_mig "
                    "SELECT conversation_id, id, title, state, fire_at_ms, repeat_weekdays_mask, "
                    "       base_time_of_day_ms, snoozed_until_ms, created_at_ms, updated_at_ms, sender_user_fp "
                    "FROM reminders;"
                    "DROP TABLE reminders;"
                    "ALTER TABLE reminders_v2_mig RENAME TO reminders;"
                    "CREATE INDEX IF NOT EXISTS idx_reminders_conv_fire ON reminders (conversation_id, fire_at_ms ASC);"
                    "COMMIT;");
                if (!rem_mig.ok()) {
                    (void)execSql(db, "ROLLBACK;");
                    closeDb();
                    return rem_mig;
                }
            }
        }

        // Jednorazova inicializace prirustkovych pocitadel kvot (M-09) pro nove nebo migrovane DB.
        {
            auto cnt_res = prepareStmt(db, "SELECT COUNT(*) FROM store_totals WHERE id = 1;");
            if (!cnt_res.ok()) {
                closeDb();
                return cnt_res.error();
            }
            bool initialized = false;
            if (sqlite3_step(cnt_res.value().get()) == SQLITE_ROW) {
                initialized = sqlite3_column_int64(cnt_res.value().get(), 0) > 0;
            }
            cnt_res.value().reset();
            if (!initialized) {
                Status bf_st = execSql(db,
                    "BEGIN IMMEDIATE;"
                    "DELETE FROM store_totals;"
                    "DELETE FROM conv_usage;"
                    "DELETE FROM author_usage;"
                    "INSERT INTO store_totals (id, total_messages, total_bytes) "
                    "SELECT 1, COUNT(*), COALESCE(SUM(LENGTH(payload_cbor) + LENGTH(kind) + 128), 0) FROM messages;"
                    "INSERT INTO conv_usage (conv_id, message_count, bytes_used) "
                    "SELECT conv_id, COUNT(*), COALESCE(SUM(LENGTH(payload_cbor) + LENGTH(kind) + 128), 0) "
                    "FROM messages GROUP BY conv_id;"
                    "INSERT INTO author_usage (origin_device_id, message_count, bytes_used) "
                    "SELECT origin_device_id, COUNT(*), COALESCE(SUM(LENGTH(payload_cbor) + LENGTH(kind) + 128), 0) "
                    "FROM messages GROUP BY origin_device_id;"
                    "COMMIT;");
                if (!bf_st.ok()) {
                    (void)execSql(db, "ROLLBACK;");
                    closeDb();
                    return bf_st;
                }
            }
        }
        return okStatus();
    }

    Status requireOpen() const {
        if (db == nullptr) {
            return makeError(ErrorCode::Busy, "ChatStoreV2: database is closed (backgrounded)");
        }
        return okStatus();
    }

    Result<uint64_t> queryCounterU64(const char* sql, std::optional<ByteView> param = std::nullopt) {
        auto stmt_res = prepareStmt(db, sql);
        if (!stmt_res.ok()) return stmt_res.error();
        sqlite3_stmt* s = stmt_res.value().get();
        if (param.has_value()) {
            bindBlob(s, 1, *param);
        }
        const int rc = sqlite3_step(s);
        if (rc == SQLITE_DONE) {
            return 0ull;
        }
        if (rc != SQLITE_ROW) {
            return sqliteError(rc, db, "queryCounterU64");
        }
        const sqlite3_int64 val = sqlite3_column_int64(s, 0);
        return val > 0 ? static_cast<uint64_t>(val) : 0ull;
    }

    // Vlozi zpravu v ramci uz otevrene BEGIN IMMEDIATE transakce s O(1) prirustkovymi pocitadly.
    Result<bool> insertMessageInTx(const MessageFrameV2& msg, uint64_t received_at_ms, bool increment_unread) {
        // 1. Kontrola idempotence (PRIMARY KEY lookup).
        {
            auto exists_res = prepareStmt(db,
                "SELECT 1 FROM messages WHERE conv_id = ?1 AND origin_device_id = ?2 AND stream = ?3 AND seq = ?4;");
            if (!exists_res.ok()) return exists_res.error();
            sqlite3_stmt* s = exists_res.value().get();
            bindBlob(s, 1, msg.conversation_id);
            bindBlob(s, 2, msg.origin_device_id);
            bindBlob(s, 3, msg.stream);
            sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(msg.seq));
            const int rc = sqlite3_step(s);
            if (rc == SQLITE_ROW) {
                return false;
            }
            if (rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(exists)");
            }
        }

        // 2. O(1) kontrola kvot pres prirustkove tabulky store_totals / conv_usage / author_usage.
        const uint64_t msg_bytes = static_cast<uint64_t>(msg.payload_cbor.size() + msg.kind.size() + 128);

        auto total_res = queryCounterU64("SELECT total_bytes FROM store_totals WHERE id = 1;");
        if (!total_res.ok()) return total_res.error();
        if (total_res.value() + msg_bytes > quota.max_bytes_total) {
            return makeError(ErrorCode::Busy, "ChatStoreV2: total storage quota exceeded");
        }

        auto conv_res = queryCounterU64("SELECT bytes_used FROM conv_usage WHERE conv_id = ?1;",
                                        ByteView(msg.conversation_id));
        if (!conv_res.ok()) return conv_res.error();
        if (conv_res.value() + msg_bytes > quota.max_bytes_per_conv) {
            return makeError(ErrorCode::Busy, "ChatStoreV2: conversation storage quota exceeded");
        }

        auto author_res = queryCounterU64("SELECT bytes_used FROM author_usage WHERE origin_device_id = ?1;",
                                          ByteView(msg.origin_device_id));
        if (!author_res.ok()) return author_res.error();
        if (author_res.value() + msg_bytes > quota.max_bytes_per_author) {
            return makeError(ErrorCode::Busy, "ChatStoreV2: author storage quota exceeded");
        }

        // 3. Vlozeni zpravy.
        {
            auto ins_res = prepareStmt(db,
                "INSERT INTO messages (conv_id, origin_device_id, stream, seq, sent_at_ms, received_at_ms, "
                "kind, roster_ver, payload_cbor, sig) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);");
            if (!ins_res.ok()) return ins_res.error();
            sqlite3_stmt* s = ins_res.value().get();
            bindBlob(s, 1, msg.conversation_id);
            bindBlob(s, 2, msg.origin_device_id);
            bindBlob(s, 3, msg.stream);
            sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(msg.seq));
            sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(msg.sent_at_ms));
            sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(received_at_ms));
            bindText(s, 7, msg.kind);
            sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(msg.roster_ver));
            bindBlob(s, 9, msg.payload_cbor);
            bindBlob(s, 10, msg.sig);

            const int rc = sqlite3_step(s);
            if (rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(insert)");
            }
        }

        // 4. O(1) aktualizace prirustkovych pocitadel kvot.
        {
            auto tot_upd = prepareStmt(db,
                "INSERT INTO store_totals (id, total_messages, total_bytes) VALUES (1, 1, ?1) "
                "ON CONFLICT(id) DO UPDATE SET "
                "total_messages = total_messages + 1, total_bytes = total_bytes + excluded.total_bytes;");
            if (!tot_upd.ok()) return tot_upd.error();
            sqlite3_bind_int64(tot_upd.value().get(), 1, static_cast<sqlite3_int64>(msg_bytes));
            if (const int rc = sqlite3_step(tot_upd.value().get()); rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(store_totals)");
            }
        }
        {
            auto conv_upd = prepareStmt(db,
                "INSERT INTO conv_usage (conv_id, message_count, bytes_used) VALUES (?1, 1, ?2) "
                "ON CONFLICT(conv_id) DO UPDATE SET "
                "message_count = message_count + 1, bytes_used = bytes_used + excluded.bytes_used;");
            if (!conv_upd.ok()) return conv_upd.error();
            bindBlob(conv_upd.value().get(), 1, msg.conversation_id);
            sqlite3_bind_int64(conv_upd.value().get(), 2, static_cast<sqlite3_int64>(msg_bytes));
            if (const int rc = sqlite3_step(conv_upd.value().get()); rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(conv_usage)");
            }
        }
        {
            auto auth_upd = prepareStmt(db,
                "INSERT INTO author_usage (origin_device_id, message_count, bytes_used) VALUES (?1, 1, ?2) "
                "ON CONFLICT(origin_device_id) DO UPDATE SET "
                "message_count = message_count + 1, bytes_used = bytes_used + excluded.bytes_used;");
            if (!auth_upd.ok()) return auth_upd.error();
            bindBlob(auth_upd.value().get(), 1, msg.origin_device_id);
            sqlite3_bind_int64(auth_upd.value().get(), 2, static_cast<sqlite3_int64>(msg_bytes));
            if (const int rc = sqlite3_step(auth_upd.value().get()); rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(author_usage)");
            }
        }

        // 5. Aktualizace streams_have.
        {
            auto have_res = prepareStmt(db,
                "INSERT INTO streams_have (conv_id, origin_device_id, stream, have_seq) VALUES (?1, ?2, ?3, ?4) "
                "ON CONFLICT(conv_id, origin_device_id, stream) DO UPDATE SET have_seq = MAX(have_seq, excluded.have_seq);");
            if (!have_res.ok()) return have_res.error();
            sqlite3_stmt* s = have_res.value().get();
            bindBlob(s, 1, msg.conversation_id);
            bindBlob(s, 2, msg.origin_device_id);
            bindBlob(s, 3, msg.stream);
            sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(msg.seq));
            if (const int rc = sqlite3_step(s); rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(streams_have)");
            }
        }

        // 6. Prirustkova aktualizace conversations.last_sent_at_ms a unread_count.
        {
            auto upd_res = prepareStmt(db,
                "UPDATE conversations SET last_sent_at_ms = MAX(last_sent_at_ms, ?1), "
                "unread_count = unread_count + ?2 WHERE conv_id = ?3;");
            if (!upd_res.ok()) return upd_res.error();
            sqlite3_stmt* s = upd_res.value().get();
            sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(msg.sent_at_ms));
            sqlite3_bind_int64(s, 2, increment_unread ? 1 : 0);
            bindBlob(s, 3, msg.conversation_id);
            if (const int rc = sqlite3_step(s); rc != SQLITE_DONE) {
                return sqliteError(rc, db, "insertMessageInTx(update_conv)");
            }
        }

        return true;
    }
};

ChatStoreV2::ChatStoreV2(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
ChatStoreV2::~ChatStoreV2() = default;

Result<std::unique_ptr<ChatStoreV2>> ChatStoreV2::open(const std::string& db_path,
                                                       crypto::SecretBytes master_key,
                                                       StoreQuotaConfig quota) {
    if (db_path.empty()) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: db_path is empty");
    }
    auto vfs_res = AeadVfs::create(std::move(master_key));
    if (!vfs_res.ok()) {
        return vfs_res.error();
    }

    auto impl     = std::make_unique<Impl>();
    impl->db_path = db_path;
    impl->quota   = quota;
    impl->vfs     = std::move(vfs_res.value());

    Status st = impl->openDb();
    if (!st.ok()) {
        return st;
    }
    return std::unique_ptr<ChatStoreV2>(new ChatStoreV2(std::move(impl)));
}

Status ChatStoreV2::onBackground() {
    if (!impl_) return okStatus();
    if (impl_->db != nullptr) {
        (void)execSql(impl_->db, "PRAGMA shrink_memory;");
        impl_->closeDb();
    }
    return okStatus();
}

Status ChatStoreV2::onForeground() {
    if (!impl_) return makeError(ErrorCode::Internal, "ChatStoreV2: null impl");
    return impl_->openDb();
}

bool ChatStoreV2::isOpen() const noexcept {
    return impl_ != nullptr && impl_->db != nullptr;
}

// --- Konverzace ----------------------------------------------------------------------------------

Status ChatStoreV2::upsertConversation(const ConversationRecord& conv) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO conversations (conv_id, kind, title, peer_user_fp, archived, unread_count, last_sent_at_ms, muted_until_ms) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) "
        "ON CONFLICT(conv_id) DO UPDATE SET "
        "kind = excluded.kind, title = excluded.title, peer_user_fp = excluded.peer_user_fp, "
        "archived = excluded.archived, unread_count = excluded.unread_count, "
        "last_sent_at_ms = MAX(conversations.last_sent_at_ms, excluded.last_sent_at_ms), "
        "muted_until_ms = excluded.muted_until_ms;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, conv.conv_id);
    sqlite3_bind_int(s, 2, static_cast<int>(conv.kind));
    bindText(s, 3, conv.title);
    if (conv.peer_user_fp.has_value()) {
        bindBlob(s, 4, *conv.peer_user_fp);
    } else {
        sqlite3_bind_null(s, 4);
    }
    sqlite3_bind_int(s, 5, conv.archived ? 1 : 0);
    sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(conv.unread_count));
    sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(conv.last_sent_at_ms));
    sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(conv.muted_until_ms));

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "upsertConversation");
    return okStatus();
}

Result<std::optional<ConversationRecord>> ChatStoreV2::getConversation(const ConversationId& conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT conv_id, kind, title, peer_user_fp, archived, unread_count, last_sent_at_ms, muted_until_ms "
        "FROM conversations WHERE conv_id = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<ConversationRecord>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getConversation");

    ConversationRecord rec;
    if (!readFixedBlob(s, 0, rec.conv_id)) return makeError(ErrorCode::Format, "invalid conv_id");
    rec.kind  = static_cast<ConversationKindV2>(sqlite3_column_int(s, 1));
    rec.title = readText(s, 2);
    if (sqlite3_column_type(s, 3) != SQLITE_NULL) {
        UserFp fp{};
        if (!readFixedBlob(s, 3, fp)) return makeError(ErrorCode::Format, "invalid peer_user_fp");
        rec.peer_user_fp = fp;
    }
    rec.archived        = sqlite3_column_int(s, 4) != 0;
    rec.unread_count    = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
    rec.last_sent_at_ms = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
    rec.muted_until_ms  = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
    return std::optional<ConversationRecord>(std::move(rec));
}

Result<std::vector<ConversationRecord>> ChatStoreV2::listConversations(bool include_archived) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    const char* sql = include_archived
        ? "SELECT conv_id, kind, title, peer_user_fp, archived, unread_count, last_sent_at_ms, muted_until_ms "
          "FROM conversations ORDER BY last_sent_at_ms DESC, conv_id ASC;"
        : "SELECT conv_id, kind, title, peer_user_fp, archived, unread_count, last_sent_at_ms, muted_until_ms "
          "FROM conversations WHERE archived = 0 ORDER BY last_sent_at_ms DESC, conv_id ASC;";

    auto stmt_res = prepareStmt(impl_->db, sql);
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<ConversationRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ConversationRecord rec;
        if (!readFixedBlob(s, 0, rec.conv_id)) return makeError(ErrorCode::Format, "invalid conv_id");
        rec.kind  = static_cast<ConversationKindV2>(sqlite3_column_int(s, 1));
        rec.title = readText(s, 2);
        if (sqlite3_column_type(s, 3) != SQLITE_NULL) {
            UserFp fp{};
            if (!readFixedBlob(s, 3, fp)) return makeError(ErrorCode::Format, "invalid peer_user_fp");
            rec.peer_user_fp = fp;
        }
        rec.archived        = sqlite3_column_int(s, 4) != 0;
        rec.unread_count    = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
        rec.last_sent_at_ms = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
        rec.muted_until_ms  = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
        out.push_back(std::move(rec));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listConversations");
    return out;
}

Status ChatStoreV2::markConversationRead(const ConversationId& conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "UPDATE conversations SET unread_count = 0 WHERE conv_id = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "markConversationRead");
    return okStatus();
}

Status ChatStoreV2::setConversationMutedUntil(const ConversationId& conv_id, uint64_t muted_until_ms) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "UPDATE conversations SET muted_until_ms = ?1 WHERE conv_id = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(muted_until_ms));
    bindBlob(s, 2, conv_id);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "setConversationMutedUntil");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: conversation not found");
    }
    return okStatus();
}

Result<uint64_t> ChatStoreV2::getConversationMutedUntil(const ConversationId& conv_id) {
    auto conv = getConversation(conv_id);
    if (!conv.ok()) return conv.error();
    if (!conv.value().has_value()) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: conversation not found");
    }
    return conv.value()->muted_until_ms;
}

// --- Zpravy + kvoty + strankovani ----------------------------------------------------------------

Result<bool> ChatStoreV2::appendMessage(const MessageFrameV2& msg, uint64_t received_at_ms, bool increment_unread) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;

    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    auto ins_res = impl_->insertMessageInTx(msg, received_at_ms, increment_unread);
    if (!ins_res.ok()) {
        rollback();
        return ins_res.error();
    }
    if (!ins_res.value()) {
        rollback();
        return false;
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return true;
}

Result<bool> ChatStoreV2::hasMessage(const ConversationId& conv_id,
                                     const DeviceId& origin_device_id,
                                     const StreamId& stream,
                                     uint64_t seq) {
    if (const Status st = impl_->requireOpen(); !st.ok()) return st;
    auto stmt_res = prepareStmt(impl_->db,
        "SELECT 1 FROM messages WHERE conv_id = ?1 AND origin_device_id = ?2 AND stream = ?3 AND seq = ?4 LIMIT 1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);
    bindBlob(s, 2, origin_device_id);
    bindBlob(s, 3, stream);
    sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(seq));
    const int rc = sqlite3_step(s);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    return sqliteError(rc, impl_->db, "hasMessage");
}

Result<HistoryPageResult> ChatStoreV2::historyPage(const ConversationId& conv_id, size_t limit,
                                                   std::optional<MessageCursor> before_cursor) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (limit == 0) {
        return HistoryPageResult{};
    }
    if (limit > 1000) {
        limit = 1000;
    }

    const char* sql = before_cursor.has_value()
        ? "SELECT conv_id, origin_device_id, stream, seq, sent_at_ms, received_at_ms, kind, roster_ver, payload_cbor, sig "
          "FROM messages "
          "WHERE conv_id = ?1 AND (sent_at_ms, origin_device_id, stream, seq) < (?2, ?3, ?4, ?5) "
          "ORDER BY sent_at_ms DESC, origin_device_id DESC, stream DESC, seq DESC "
          "LIMIT ?6;"
        : "SELECT conv_id, origin_device_id, stream, seq, sent_at_ms, received_at_ms, kind, roster_ver, payload_cbor, sig "
          "FROM messages "
          "WHERE conv_id = ?1 "
          "ORDER BY sent_at_ms DESC, origin_device_id DESC, stream DESC, seq DESC "
          "LIMIT ?2;";

    auto stmt_res = prepareStmt(impl_->db, sql);
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, conv_id);
    const sqlite3_int64 fetch_limit = static_cast<sqlite3_int64>(limit + 1);
    if (before_cursor.has_value()) {
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(before_cursor->sent_at_ms));
        bindBlob(s, 3, before_cursor->origin_device_id);
        bindBlob(s, 4, before_cursor->stream);
        sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(before_cursor->seq));
        sqlite3_bind_int64(s, 6, fetch_limit);
    } else {
        sqlite3_bind_int64(s, 2, fetch_limit);
    }

    HistoryPageResult res;
    res.messages.reserve(limit);
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        if (res.messages.size() == limit) {
            res.has_more = true;
            break;
        }
        StoredMessage m;
        if (!readFixedBlob(s, 0, m.frame.conversation_id) ||
            !readFixedBlob(s, 1, m.frame.origin_device_id) ||
            !readFixedBlob(s, 2, m.frame.stream) ||
            !readFixedBlob(s, 9, m.frame.sig)) {
            return makeError(ErrorCode::Format, "ChatStoreV2: corrupted message row");
        }
        m.frame.seq          = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        m.frame.sent_at_ms   = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        m.received_at_ms     = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
        m.frame.kind         = readText(s, 6);
        m.frame.roster_ver   = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
        m.frame.payload_cbor = readVarBlob(s, 8);
        res.messages.push_back(std::move(m));
    }
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
        return sqliteError(rc, impl_->db, "historyPage");
    }
    if (res.has_more && !res.messages.empty()) {
        const auto& last = res.messages.back().frame;
        res.next_cursor  = MessageCursor{last.sent_at_ms, last.origin_device_id, last.stream, last.seq};
    }
    return res;
}

Result<std::vector<MessageFrameV2>> ChatStoreV2::listMessagesMissingForPeer(const ConversationId& conv_id,
                                                                            const DeviceId& peer_device_id,
                                                                            size_t max_messages) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (max_messages == 0) return std::vector<MessageFrameV2>{};
    if (max_messages > 1024) max_messages = 1024;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT m.conv_id, m.origin_device_id, m.stream, m.seq, m.sent_at_ms, m.kind, m.roster_ver, "
        "       m.payload_cbor, m.sig "
        "FROM messages m "
        "LEFT JOIN peer_have ph "
        "  ON ph.conv_id = m.conv_id AND ph.peer_device_id = ?2 "
        " AND ph.origin_device_id = m.origin_device_id AND ph.stream = m.stream "
        "WHERE m.conv_id = ?1 AND m.seq > COALESCE(ph.have_seq, 0) "
        "ORDER BY m.sent_at_ms ASC, m.origin_device_id ASC, m.stream ASC, m.seq ASC "
        "LIMIT ?3;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);
    bindBlob(s, 2, peer_device_id);
    sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(max_messages));

    std::vector<MessageFrameV2> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        MessageFrameV2 m;
        if (!readFixedBlob(s, 0, m.conversation_id) ||
            !readFixedBlob(s, 1, m.origin_device_id) ||
            !readFixedBlob(s, 2, m.stream) ||
            !readFixedBlob(s, 8, m.sig)) {
            return makeError(ErrorCode::Format, "ChatStoreV2: corrupted message row in listMessagesMissingForPeer");
        }
        m.seq          = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        m.sent_at_ms   = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        m.kind         = readText(s, 5);
        m.roster_ver   = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
        m.payload_cbor = readVarBlob(s, 7);
        out.push_back(std::move(m));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listMessagesMissingForPeer");
    return out;
}

// --- Sync a dorucenky ----------------------------------------------------------------------------

Result<std::vector<StreamHaveRecord>> ChatStoreV2::listStreamsHave(const ConversationId& conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT origin_device_id, stream, have_seq FROM streams_have "
        "WHERE conv_id = ?1 ORDER BY origin_device_id ASC, stream ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);

    std::vector<StreamHaveRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        StreamHaveRecord r;
        if (!readFixedBlob(s, 0, r.origin_device_id) || !readFixedBlob(s, 1, r.stream)) {
            return makeError(ErrorCode::Format, "invalid streams_have row");
        }
        r.have_seq = static_cast<uint64_t>(sqlite3_column_int64(s, 2));
        out.push_back(r);
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listStreamsHave");
    return out;
}

Status ChatStoreV2::upsertPeerHave(const ConversationId& conv_id, const PeerHaveRecord& ph) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;
    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    bool exists = false;
    {
        auto ex_res = prepareStmt(impl_->db,
            "SELECT 1 FROM peer_have WHERE conv_id = ?1 AND peer_device_id = ?2 "
            "AND origin_device_id = ?3 AND stream = ?4;");
        if (!ex_res.ok()) {
            rollback();
            return ex_res.error();
        }
        sqlite3_stmt* s = ex_res.value().get();
        bindBlob(s, 1, conv_id);
        bindBlob(s, 2, ph.peer_device_id);
        bindBlob(s, 3, ph.origin_device_id);
        bindBlob(s, 4, ph.stream);
        const int rc = sqlite3_step(s);
        if (rc == SQLITE_ROW) {
            exists = true;
        } else if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "upsertPeerHave(exists)");
            rollback();
            return err;
        }
    }

    if (!exists) {
        // L-17: Omezeni poctu peer_have zaznamu pro ochranu proti memory/DB exhaustion.
        {
            auto peer_cnt_res = prepareStmt(impl_->db,
                "SELECT COUNT(*) FROM peer_have WHERE conv_id = ?1 AND peer_device_id = ?2;");
            if (!peer_cnt_res.ok()) {
                rollback();
                return peer_cnt_res.error();
            }
            sqlite3_stmt* s = peer_cnt_res.value().get();
            bindBlob(s, 1, conv_id);
            bindBlob(s, 2, ph.peer_device_id);
            if (sqlite3_step(s) != SQLITE_ROW) {
                rollback();
                return makeError(ErrorCode::Io, "ChatStoreV2: failed to count peer_have per peer");
            }
            if (static_cast<size_t>(sqlite3_column_int64(s, 0)) >= kMaxPeerHaveStreamsPerPeer) {
                rollback();
                return makeError(ErrorCode::Busy, "ChatStoreV2: per-peer peer_have stream quota exceeded");
            }
        }
        {
            auto conv_cnt_res = prepareStmt(impl_->db,
                "SELECT COUNT(*) FROM peer_have WHERE conv_id = ?1;");
            if (!conv_cnt_res.ok()) {
                rollback();
                return conv_cnt_res.error();
            }
            sqlite3_stmt* s = conv_cnt_res.value().get();
            bindBlob(s, 1, conv_id);
            if (sqlite3_step(s) != SQLITE_ROW) {
                rollback();
                return makeError(ErrorCode::Io, "ChatStoreV2: failed to count peer_have per conversation");
            }
            if (static_cast<size_t>(sqlite3_column_int64(s, 0)) >= kMaxPeerHaveEntriesPerConversation) {
                rollback();
                return makeError(ErrorCode::Busy, "ChatStoreV2: conversation peer_have quota exceeded");
            }
        }
    }

    {
        auto stmt_res = prepareStmt(impl_->db,
            "INSERT INTO peer_have (conv_id, peer_device_id, origin_device_id, stream, have_seq, read_seq, read_at_ms) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) "
            "ON CONFLICT(conv_id, peer_device_id, origin_device_id, stream) DO UPDATE SET "
            "have_seq = MAX(have_seq, excluded.have_seq), "
            "read_seq = MAX(read_seq, excluded.read_seq), "
            "read_at_ms = MAX(read_at_ms, excluded.read_at_ms);");
        if (!stmt_res.ok()) {
            rollback();
            return stmt_res.error();
        }
        sqlite3_stmt* s = stmt_res.value().get();

        bindBlob(s, 1, conv_id);
        bindBlob(s, 2, ph.peer_device_id);
        bindBlob(s, 3, ph.origin_device_id);
        bindBlob(s, 4, ph.stream);
        sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(ph.have_seq));
        sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(ph.read_seq));
        sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(ph.read_at_ms));

        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "upsertPeerHave");
            rollback();
            return err;
        }
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return okStatus();
}

Result<std::vector<PeerHaveRecord>> ChatStoreV2::listPeerHave(const ConversationId& conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT peer_device_id, origin_device_id, stream, have_seq, read_seq, read_at_ms "
        "FROM peer_have WHERE conv_id = ?1 ORDER BY peer_device_id ASC, origin_device_id ASC, stream ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);

    std::vector<PeerHaveRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        PeerHaveRecord r;
        if (!readFixedBlob(s, 0, r.peer_device_id) ||
            !readFixedBlob(s, 1, r.origin_device_id) ||
            !readFixedBlob(s, 2, r.stream)) {
            return makeError(ErrorCode::Format, "invalid peer_have row");
        }
        r.have_seq   = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        r.read_seq   = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        r.read_at_ms = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
        out.push_back(r);
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listPeerHave");
    return out;
}

// --- Kontakty, vlastni atributy, viditelnost -----------------------------------------------------

Status ChatStoreV2::upsertContact(const ContactRecord& contact) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (!contact.user_public_key.empty() && contact.user_public_key.size() != 65) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: user_public_key must be 65 B SEC1 or empty");
    }

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO contacts (user_fp, display_name, nickname, company, email, phone, key_verified, "
        "visibility, notify_online, blocked, last_seen_ms, created_at_ms, updated_at_ms, user_public_key, signed_device_list) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) "
        "ON CONFLICT(user_fp) DO UPDATE SET "
        "display_name = excluded.display_name, nickname = excluded.nickname, company = excluded.company, "
        "email = excluded.email, phone = excluded.phone, key_verified = excluded.key_verified, "
        "visibility = excluded.visibility, notify_online = excluded.notify_online, blocked = excluded.blocked, "
        "last_seen_ms = MAX(contacts.last_seen_ms, excluded.last_seen_ms), "
        "updated_at_ms = excluded.updated_at_ms, "
        "user_public_key = CASE WHEN length(excluded.user_public_key) > 0 THEN excluded.user_public_key ELSE contacts.user_public_key END, "
        "signed_device_list = CASE WHEN length(excluded.signed_device_list) > 0 THEN excluded.signed_device_list ELSE contacts.signed_device_list END;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, contact.user_fp);
    bindText(s, 2, contact.display_name);
    bindText(s, 3, contact.nickname);
    bindText(s, 4, contact.company);
    bindText(s, 5, contact.email);
    bindText(s, 6, contact.phone);
    sqlite3_bind_int(s, 7, contact.key_verified ? 1 : 0);
    bindText(s, 8, contactVisibilityName(contact.visibility));
    sqlite3_bind_int(s, 9, contact.notify_online ? 1 : 0);
    sqlite3_bind_int(s, 10, contact.blocked ? 1 : 0);
    sqlite3_bind_int64(s, 11, static_cast<sqlite3_int64>(contact.last_seen_ms));
    sqlite3_bind_int64(s, 12, static_cast<sqlite3_int64>(contact.created_at_ms));
    sqlite3_bind_int64(s, 13, static_cast<sqlite3_int64>(contact.updated_at_ms));
    bindBlob(s, 14, contact.user_public_key);
    bindBlob(s, 15, contact.signed_device_list);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "upsertContact");
    return okStatus();
}

Result<std::optional<ContactRecord>> ChatStoreV2::getContact(const UserFp& user_fp) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT user_fp, display_name, nickname, company, email, phone, key_verified, "
        "visibility, notify_online, blocked, last_seen_ms, created_at_ms, updated_at_ms, user_public_key, signed_device_list "
        "FROM contacts WHERE user_fp = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, user_fp);

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<ContactRecord>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getContact");

    ContactRecord c;
    if (!readFixedBlob(s, 0, c.user_fp)) return makeError(ErrorCode::Format, "invalid contact user_fp");
    c.display_name       = readText(s, 1);
    c.nickname           = readText(s, 2);
    c.company            = readText(s, 3);
    c.email              = readText(s, 4);
    c.phone              = readText(s, 5);
    c.key_verified       = sqlite3_column_int(s, 6) != 0;
    auto vis             = parseContactVisibility(readText(s, 7));
    c.visibility         = vis.value_or(ContactVisibility::Visible);
    c.notify_online      = sqlite3_column_int(s, 8) != 0;
    c.blocked            = sqlite3_column_int(s, 9) != 0;
    c.last_seen_ms       = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
    c.created_at_ms      = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
    c.updated_at_ms      = static_cast<uint64_t>(sqlite3_column_int64(s, 12));
    c.user_public_key    = readVarBlob(s, 13);
    c.signed_device_list = readVarBlob(s, 14);
    return std::optional<ContactRecord>(std::move(c));
}

Result<std::vector<ContactRecord>> ChatStoreV2::listContacts() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT user_fp, display_name, nickname, company, email, phone, key_verified, "
        "visibility, notify_online, blocked, last_seen_ms, created_at_ms, updated_at_ms, user_public_key, signed_device_list "
        "FROM contacts ORDER BY display_name ASC, user_fp ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<ContactRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ContactRecord c;
        if (!readFixedBlob(s, 0, c.user_fp)) return makeError(ErrorCode::Format, "invalid contact user_fp");
        c.display_name       = readText(s, 1);
        c.nickname           = readText(s, 2);
        c.company            = readText(s, 3);
        c.email              = readText(s, 4);
        c.phone              = readText(s, 5);
        c.key_verified       = sqlite3_column_int(s, 6) != 0;
        auto vis             = parseContactVisibility(readText(s, 7));
        c.visibility         = vis.value_or(ContactVisibility::Visible);
        c.notify_online      = sqlite3_column_int(s, 8) != 0;
        c.blocked            = sqlite3_column_int(s, 9) != 0;
        c.last_seen_ms       = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
        c.created_at_ms      = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
        c.updated_at_ms      = static_cast<uint64_t>(sqlite3_column_int64(s, 12));
        c.user_public_key    = readVarBlob(s, 13);
        c.signed_device_list = readVarBlob(s, 14);
        out.push_back(std::move(c));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listContacts");
    return out;
}

Status ChatStoreV2::setContactVisibility(const UserFp& user_fp, ContactVisibility visibility) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "UPDATE contacts SET visibility = ?1 WHERE user_fp = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindText(s, 1, contactVisibilityName(visibility));
    bindBlob(s, 2, user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "setContactVisibility");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: contact not found");
    }
    return okStatus();
}

Status ChatStoreV2::setContactNotifyOnline(const UserFp& user_fp, bool notify_online) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "UPDATE contacts SET notify_online = ?1 WHERE user_fp = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    sqlite3_bind_int(s, 1, notify_online ? 1 : 0);
    bindBlob(s, 2, user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "setContactNotifyOnline");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: contact not found");
    }
    return okStatus();
}

Status ChatStoreV2::blockContact(const UserFp& user_fp, bool blocked) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "UPDATE contacts SET blocked = ?1 WHERE user_fp = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    sqlite3_bind_int(s, 1, blocked ? 1 : 0);
    bindBlob(s, 2, user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "blockContact");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: contact not found");
    }
    return okStatus();
}

Status ChatStoreV2::deleteContact(const UserFp& user_fp) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db, "DELETE FROM contacts WHERE user_fp = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "deleteContact");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: contact not found");
    }
    return okStatus();
}

Status ChatStoreV2::updateContactLastSeen(const UserFp& user_fp, uint64_t last_seen_ms) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "UPDATE contacts SET last_seen_ms = MAX(last_seen_ms, ?1) WHERE user_fp = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(last_seen_ms));
    bindBlob(s, 2, user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "updateContactLastSeen");
    return okStatus();
}

Status ChatStoreV2::defineContactAttr(const ContactAttrDef& def) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (def.attr_key.empty() || def.label.empty()) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: attr_key and label must be non-empty");
    }

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO contact_attr_defs (attr_key, label, value_type, sort_order) VALUES (?1, ?2, ?3, ?4) "
        "ON CONFLICT(attr_key) DO UPDATE SET label = excluded.label, value_type = excluded.value_type, "
        "sort_order = excluded.sort_order;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindText(s, 1, def.attr_key);
    bindText(s, 2, def.label);
    bindText(s, 3, def.value_type);
    sqlite3_bind_int(s, 4, def.sort_order);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "defineContactAttr");
    return okStatus();
}

Result<std::vector<ContactAttrDef>> ChatStoreV2::listContactAttrDefs() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT attr_key, label, value_type, sort_order FROM contact_attr_defs ORDER BY sort_order ASC, attr_key ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<ContactAttrDef> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ContactAttrDef d;
        d.attr_key   = readText(s, 0);
        d.label      = readText(s, 1);
        d.value_type = readText(s, 2);
        d.sort_order = sqlite3_column_int(s, 3);
        out.push_back(std::move(d));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listContactAttrDefs");
    return out;
}

Status ChatStoreV2::setContactAttrValue(const UserFp& user_fp, std::string_view attr_key, std::string_view value) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO contact_attr_values (user_fp, attr_key, value) VALUES (?1, ?2, ?3) "
        "ON CONFLICT(user_fp, attr_key) DO UPDATE SET value = excluded.value;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, user_fp);
    bindText(s, 2, attr_key);
    bindText(s, 3, value);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "setContactAttrValue");
    return okStatus();
}

Result<std::vector<ContactAttrValue>> ChatStoreV2::getContactAttrValues(const UserFp& user_fp) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT v.attr_key, v.value FROM contact_attr_values v "
        "JOIN contact_attr_defs d ON d.attr_key = v.attr_key "
        "WHERE v.user_fp = ?1 ORDER BY d.sort_order ASC, v.attr_key ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, user_fp);

    std::vector<ContactAttrValue> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        out.push_back(ContactAttrValue{readText(s, 0), readText(s, 1)});
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "getContactAttrValues");
    return out;
}

Status ChatStoreV2::setContactDevices(const UserFp& user_fp, const std::vector<ContactDeviceRecord>& devices) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (devices.size() > kMaxDevicesPerContact) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: contact device count exceeds limit");
    }

    for (const auto& d : devices) {
        const bool fp_is_zero = std::all_of(d.user_fp.begin(), d.user_fp.end(), [](uint8_t b) { return b == 0; });
        if (!fp_is_zero && d.user_fp != user_fp) {
            return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: contact device user_fp mismatch");
        }
    }

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;
    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    {
        auto del_res = prepareStmt(impl_->db, "DELETE FROM contact_devices WHERE user_fp = ?1;");
        if (!del_res.ok()) {
            rollback();
            return del_res.error();
        }
        sqlite3_stmt* s = del_res.value().get();
        bindBlob(s, 1, user_fp);
        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "setContactDevices(delete)");
            rollback();
            return err;
        }
    }

    if (!devices.empty()) {
        auto ins_res = prepareStmt(impl_->db,
            "INSERT INTO contact_devices (user_fp, device_id, signing_public_key) VALUES (?1, ?2, ?3) "
            "ON CONFLICT(user_fp, device_id) DO UPDATE SET signing_public_key = excluded.signing_public_key;");
        if (!ins_res.ok()) {
            rollback();
            return ins_res.error();
        }
        sqlite3_stmt* s = ins_res.value().get();
        for (const auto& d : devices) {
            sqlite3_reset(s);
            sqlite3_clear_bindings(s);
            bindBlob(s, 1, user_fp);
            bindBlob(s, 2, d.device_id);
            bindBlob(s, 3, d.signing_public_key);
            const int rc = sqlite3_step(s);
            if (rc != SQLITE_DONE) {
                Error err = sqliteError(rc, impl_->db, "setContactDevices(insert)");
                rollback();
                return err;
            }
        }
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return okStatus();
}

Result<std::vector<ContactDeviceRecord>> ChatStoreV2::listAllContactDevices() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT cd.user_fp, cd.device_id, cd.signing_public_key "
        "FROM contact_devices cd "
        "JOIN contacts c ON c.user_fp = cd.user_fp "
        "WHERE c.blocked = 0 "
        "ORDER BY cd.user_fp ASC, cd.device_id ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<ContactDeviceRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ContactDeviceRecord r;
        if (!readFixedBlob(s, 0, r.user_fp) ||
            !readFixedBlob(s, 1, r.device_id) ||
            !readFixedBlob(s, 2, r.signing_public_key)) {
            return makeError(ErrorCode::Format, "ChatStoreV2: invalid contact_devices row");
        }
        out.push_back(r);
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listAllContactDevices");
    return out;
}

// --- Scratch-pady a kruhovy buffer revizi (max 32) -----------------------------------------------

Status ChatStoreV2::upsertScratchpad(const ScratchpadRecord& pad) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    const bool all_lww_zero = (pad.title_version.counter == 0 && pad.text_version.counter == 0 &&
                               pad.deleted_version.counter == 0 && pad.version.counter > 0);
    const LamportVersion& title_ver = all_lww_zero ? pad.version : pad.title_version;
    const LamportVersion& body_ver  = all_lww_zero ? pad.version : pad.text_version;
    const LamportVersion& chk_ver   = all_lww_zero ? pad.version : pad.deleted_version;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO scratchpads (conv_id, pad_id, title, text, version_counter, parent_counter, "
        "origin_device_id, title_clock, title_parent_clock, title_actor, body_clock, body_parent_clock, "
        "body_actor, checklist_clock, checklist_parent_clock, checklist_actor, updated_at_ms, deleted) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18) "
        "ON CONFLICT(conv_id, pad_id) DO UPDATE SET "
        "title = excluded.title, text = excluded.text, version_counter = excluded.version_counter, "
        "parent_counter = excluded.parent_counter, origin_device_id = excluded.origin_device_id, "
        "title_clock = excluded.title_clock, title_parent_clock = excluded.title_parent_clock, "
        "title_actor = excluded.title_actor, body_clock = excluded.body_clock, "
        "body_parent_clock = excluded.body_parent_clock, body_actor = excluded.body_actor, "
        "checklist_clock = excluded.checklist_clock, checklist_parent_clock = excluded.checklist_parent_clock, "
        "checklist_actor = excluded.checklist_actor, updated_at_ms = excluded.updated_at_ms, "
        "deleted = excluded.deleted;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, pad.conv_id);
    bindBlob(s, 2, pad.pad_id);
    bindText(s, 3, pad.title);
    bindText(s, 4, pad.text);
    sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(pad.version.counter));
    sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(pad.version.parent_counter));
    bindBlob(s, 7, pad.version.origin_device_id);
    sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(title_ver.counter));
    sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(title_ver.parent_counter));
    bindBlob(s, 10, title_ver.origin_device_id);
    sqlite3_bind_int64(s, 11, static_cast<sqlite3_int64>(body_ver.counter));
    sqlite3_bind_int64(s, 12, static_cast<sqlite3_int64>(body_ver.parent_counter));
    bindBlob(s, 13, body_ver.origin_device_id);
    sqlite3_bind_int64(s, 14, static_cast<sqlite3_int64>(chk_ver.counter));
    sqlite3_bind_int64(s, 15, static_cast<sqlite3_int64>(chk_ver.parent_counter));
    bindBlob(s, 16, chk_ver.origin_device_id);
    sqlite3_bind_int64(s, 17, static_cast<sqlite3_int64>(pad.updated_at_ms));
    sqlite3_bind_int(s, 18, pad.deleted ? 1 : 0);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "upsertScratchpad");
    return okStatus();
}

Result<std::optional<ScratchpadRecord>> ChatStoreV2::getScratchpad(const ConversationId& conv_id, const PadId& pad_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT conv_id, pad_id, title, text, version_counter, parent_counter, origin_device_id, "
        "title_clock, title_parent_clock, title_actor, body_clock, body_parent_clock, body_actor, "
        "checklist_clock, checklist_parent_clock, checklist_actor, updated_at_ms, deleted "
        "FROM scratchpads WHERE conv_id = ?1 AND pad_id = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);
    bindBlob(s, 2, pad_id);

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<ScratchpadRecord>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getScratchpad");

    ScratchpadRecord r;
    if (!readFixedBlob(s, 0, r.conv_id) || !readFixedBlob(s, 1, r.pad_id) ||
        !readFixedBlob(s, 6, r.version.origin_device_id)) {
        return makeError(ErrorCode::Format, "invalid scratchpad row");
    }
    r.title                  = readText(s, 2);
    r.text                   = readText(s, 3);
    r.version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
    r.version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 5));

    r.title_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
    r.title_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
    (void)readFixedBlob(s, 9, r.title_version.origin_device_id);

    r.text_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
    r.text_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
    (void)readFixedBlob(s, 12, r.text_version.origin_device_id);

    r.deleted_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 13));
    r.deleted_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 14));
    (void)readFixedBlob(s, 15, r.deleted_version.origin_device_id);

    if (r.title_version.counter == 0 && r.text_version.counter == 0 &&
        r.deleted_version.counter == 0 && r.version.counter > 0) {
        r.title_version   = r.version;
        r.text_version    = r.version;
        r.deleted_version = r.version;
    }

    r.updated_at_ms = static_cast<uint64_t>(sqlite3_column_int64(s, 16));
    r.deleted       = sqlite3_column_int(s, 17) != 0;
    return std::optional<ScratchpadRecord>(std::move(r));
}

Result<std::vector<ScratchpadRecord>> ChatStoreV2::listAllScratchpads() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT conv_id, pad_id, title, text, version_counter, parent_counter, origin_device_id, "
        "title_clock, title_parent_clock, title_actor, body_clock, body_parent_clock, body_actor, "
        "checklist_clock, checklist_parent_clock, checklist_actor, updated_at_ms, deleted "
        "FROM scratchpads ORDER BY conv_id ASC, pad_id ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<ScratchpadRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ScratchpadRecord r;
        if (!readFixedBlob(s, 0, r.conv_id) || !readFixedBlob(s, 1, r.pad_id) ||
            !readFixedBlob(s, 6, r.version.origin_device_id)) {
            return makeError(ErrorCode::Format, "invalid scratchpad row");
        }
        r.title                  = readText(s, 2);
        r.text                   = readText(s, 3);
        r.version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        r.version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 5));

        r.title_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
        r.title_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
        (void)readFixedBlob(s, 9, r.title_version.origin_device_id);

        r.text_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
        r.text_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
        (void)readFixedBlob(s, 12, r.text_version.origin_device_id);

        r.deleted_version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 13));
        r.deleted_version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 14));
        (void)readFixedBlob(s, 15, r.deleted_version.origin_device_id);

        if (r.title_version.counter == 0 && r.text_version.counter == 0 &&
            r.deleted_version.counter == 0 && r.version.counter > 0) {
            r.title_version   = r.version;
            r.text_version    = r.version;
            r.deleted_version = r.version;
        }

        r.updated_at_ms = static_cast<uint64_t>(sqlite3_column_int64(s, 16));
        r.deleted       = sqlite3_column_int(s, 17) != 0;
        out.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listAllScratchpads");
    return out;
}

// --- Pripominky / budiky -------------------------------------------------------------------------

Status ChatStoreV2::upsertReminder(const StoredReminderRecord& rec) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO reminders (conversation_id, id, title, state, fire_at_ms, repeat_weekdays_mask, "
        "base_time_of_day_ms, snoozed_until_ms, created_at_ms, updated_at_ms, sender_user_fp) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) "
        "ON CONFLICT(conversation_id, id) DO UPDATE SET "
        "title = excluded.title, state = excluded.state, "
        "fire_at_ms = excluded.fire_at_ms, repeat_weekdays_mask = excluded.repeat_weekdays_mask, "
        "base_time_of_day_ms = excluded.base_time_of_day_ms, snoozed_until_ms = excluded.snoozed_until_ms, "
        "updated_at_ms = excluded.updated_at_ms, sender_user_fp = excluded.sender_user_fp;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, rec.conv_id);
    bindBlob(s, 2, rec.reminder.reminder_id);
    bindText(s, 3, rec.reminder.text);
    bindText(s, 4, reminderStateName(rec.reminder.state));
    sqlite3_bind_int64(s, 5, static_cast<sqlite3_int64>(rec.reminder.fire_at_ms));
    sqlite3_bind_int(s, 6, static_cast<int>(rec.reminder.repeat_weekdays_mask));
    sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(rec.reminder.base_time_of_day_ms));
    sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(rec.reminder.snoozed_until_ms));
    sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(rec.reminder.created_at_ms));
    sqlite3_bind_int64(s, 10, static_cast<sqlite3_int64>(rec.reminder.updated_at_ms));
    bindBlob(s, 11, rec.reminder.proposer_user_fp);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "upsertReminder");
    return okStatus();
}

Result<std::vector<StoredReminderRecord>> ChatStoreV2::listReminders(std::optional<ConversationId> conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    const char* sql = conv_id.has_value()
        ? "SELECT id, conversation_id, title, state, fire_at_ms, repeat_weekdays_mask, "
          "base_time_of_day_ms, snoozed_until_ms, created_at_ms, updated_at_ms, sender_user_fp "
          "FROM reminders WHERE conversation_id = ?1 ORDER BY fire_at_ms ASC, id ASC;"
        : "SELECT id, conversation_id, title, state, fire_at_ms, repeat_weekdays_mask, "
          "base_time_of_day_ms, snoozed_until_ms, created_at_ms, updated_at_ms, sender_user_fp "
          "FROM reminders ORDER BY fire_at_ms ASC, id ASC;";

    auto stmt_res = prepareStmt(impl_->db, sql);
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    if (conv_id.has_value()) {
        bindBlob(s, 1, *conv_id);
    }

    std::vector<StoredReminderRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        StoredReminderRecord r;
        if (!readFixedBlob(s, 0, r.reminder.reminder_id) ||
            !readFixedBlob(s, 1, r.conv_id) ||
            !readFixedBlob(s, 10, r.reminder.proposer_user_fp)) {
            return makeError(ErrorCode::Format, "invalid reminder row");
        }
        r.reminder.text                 = readText(s, 2);
        auto parsed_state               = parseReminderState(readText(s, 3));
        if (!parsed_state.has_value()) return makeError(ErrorCode::Format, "invalid reminder state");
        r.reminder.state                = *parsed_state;
        r.reminder.fire_at_ms           = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        r.reminder.repeat_weekdays_mask = static_cast<uint8_t>(sqlite3_column_int(s, 5) & 0x7F);
        r.reminder.base_time_of_day_ms  = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
        r.reminder.snoozed_until_ms     = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
        r.reminder.created_at_ms        = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
        r.reminder.updated_at_ms        = static_cast<uint64_t>(sqlite3_column_int64(s, 9));
        out.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listReminders");
    return out;
}

Status ChatStoreV2::deleteReminder(const ReminderId& id, std::optional<ConversationId> conv_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = conv_id.has_value()
        ? prepareStmt(impl_->db, "DELETE FROM reminders WHERE conversation_id = ?1 AND id = ?2;")
        : prepareStmt(impl_->db, "DELETE FROM reminders WHERE id = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    if (conv_id.has_value()) {
        bindBlob(s, 1, *conv_id);
        bindBlob(s, 2, id);
    } else {
        bindBlob(s, 1, id);
    }

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "deleteReminder");
    if (sqlite3_changes(impl_->db) == 0) {
        return makeError(ErrorCode::NotFound, "ChatStoreV2: reminder not found");
    }
    return okStatus();
}

// --- Nastaveni aplikace (app_settings) -----------------------------------------------------------

Result<AppSettingsRecord> ChatStoreV2::loadAppSettings() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT is_invisible, is_sleep, theme_mode, palette, wallpaper, surface_alpha, "
        "lock_screen_privacy, notification_sounds_json, exif_strip "
        "FROM app_settings WHERE id = 1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) {
        return AppSettingsRecord{};
    }
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "loadAppSettings");

    AppSettingsRecord out;
    out.is_invisible             = sqlite3_column_int(s, 0) != 0;
    out.is_sleep                 = sqlite3_column_int(s, 1) != 0;
    out.theme_mode               = readText(s, 2);
    out.palette                  = readText(s, 3);
    out.wallpaper                = readText(s, 4);
    out.surface_alpha            = sqlite3_column_double(s, 5);
    out.lock_screen_privacy      = readText(s, 6);
    out.notification_sounds_json = readText(s, 7);
    out.exif_strip               = sqlite3_column_int(s, 8) != 0;
    return out;
}

Status ChatStoreV2::saveAppSettings(const AppSettingsRecord& settings) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO app_settings (id, is_invisible, is_sleep, theme_mode, palette, wallpaper, "
        "surface_alpha, lock_screen_privacy, notification_sounds_json, exif_strip) "
        "VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
        "ON CONFLICT(id) DO UPDATE SET "
        "is_invisible = excluded.is_invisible, is_sleep = excluded.is_sleep, "
        "theme_mode = excluded.theme_mode, palette = excluded.palette, "
        "wallpaper = excluded.wallpaper, surface_alpha = excluded.surface_alpha, "
        "lock_screen_privacy = excluded.lock_screen_privacy, "
        "notification_sounds_json = excluded.notification_sounds_json, "
        "exif_strip = excluded.exif_strip;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    sqlite3_bind_int(s, 1, settings.is_invisible ? 1 : 0);
    sqlite3_bind_int(s, 2, settings.is_sleep ? 1 : 0);
    bindText(s, 3, settings.theme_mode);
    bindText(s, 4, settings.palette);
    bindText(s, 5, settings.wallpaper);
    sqlite3_bind_double(s, 6, settings.surface_alpha);
    bindText(s, 7, settings.lock_screen_privacy);
    bindText(s, 8, settings.notification_sounds_json);
    sqlite3_bind_int(s, 9, settings.exif_strip ? 1 : 0);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "saveAppSettings");
    return okStatus();
}

Result<std::optional<PersistedAccountIdentity>> ChatStoreV2::loadAccountIdentity() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT user_id, user_fp, user_public_key, signed_device_list, "
        "primary_relay, primary_service_key, secondary_relay_host, secondary_service_key "
        "FROM account_identity WHERE id = 1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) {
        return std::optional<PersistedAccountIdentity>{};
    }
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "loadAccountIdentity");

    PersistedAccountIdentity out;
    out.user_id = readText(s, 0);
    if (!readFixedBlob(s, 1, out.user_fp)) {
        return makeError(ErrorCode::Format, "ChatStoreV2: invalid user_fp in account_identity");
    }
    out.user_public_key    = readVarBlob(s, 2);
    out.signed_device_list = readVarBlob(s, 3);
    out.primary_relay      = readText(s, 4);
    const std::vector<uint8_t> pk_bytes = readVarBlob(s, 5);
    if (pk_bytes.size() == crypto::X25519PublicKey{}.size()) {
        crypto::X25519PublicKey pk{};
        std::memcpy(pk.data(), pk_bytes.data(), pk.size());
        out.primary_service_key = pk;
    }
    out.secondary_relay_host = readText(s, 6);
    const std::vector<uint8_t> sk_bytes = readVarBlob(s, 7);
    if (sk_bytes.size() == crypto::X25519PublicKey{}.size()) {
        crypto::X25519PublicKey sk{};
        std::memcpy(sk.data(), sk_bytes.data(), sk.size());
        out.secondary_service_key = sk;
    }
    return std::optional<PersistedAccountIdentity>(std::move(out));
}

Status ChatStoreV2::saveAccountIdentity(const PersistedAccountIdentity& identity) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (!identity.user_public_key.empty() && identity.user_public_key.size() != 65) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: account user_public_key must be 65 B SEC1 or empty");
    }

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO account_identity (id, user_id, user_fp, user_public_key, signed_device_list, "
        "primary_relay, primary_service_key, secondary_relay_host, secondary_service_key) "
        "VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) "
        "ON CONFLICT(id) DO UPDATE SET "
        "user_id = excluded.user_id, user_fp = excluded.user_fp, "
        "user_public_key = excluded.user_public_key, signed_device_list = excluded.signed_device_list, "
        "primary_relay = excluded.primary_relay, primary_service_key = excluded.primary_service_key, "
        "secondary_relay_host = excluded.secondary_relay_host, "
        "secondary_service_key = excluded.secondary_service_key;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindText(s, 1, identity.user_id);
    bindBlob(s, 2, identity.user_fp);
    bindBlob(s, 3, identity.user_public_key);
    bindBlob(s, 4, identity.signed_device_list);
    bindText(s, 5, identity.primary_relay);
    if (identity.primary_service_key.has_value()) {
        bindBlob(s, 6, *identity.primary_service_key);
    } else {
        bindBlob(s, 6, ByteView{});
    }
    bindText(s, 7, identity.secondary_relay_host);
    if (identity.secondary_service_key.has_value()) {
        bindBlob(s, 8, *identity.secondary_service_key);
    } else {
        bindBlob(s, 8, ByteView{});
    }

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "saveAccountIdentity");
    return okStatus();
}

// --- Atomicky SQLite snapshot (migrace) a crypto-shred -------------------------------------------

Result<ChatStoreV2::StagedDbSnapshotInfo> ChatStoreV2::exportToEncryptedStagingDb(
    const std::string& staging_db_path, ByteView staging_key) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (staging_db_path.empty() || staging_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "exportToEncryptedStagingDb: invalid parameters");
    }

    auto vfs_res = AeadVfs::create(crypto::SecretBytes(staging_key));
    if (!vfs_res.ok()) return vfs_res.error();
    auto& stage_vfs = vfs_res.value();

    std::error_code ec;
    const fs::path sp = v2Utf8Path(staging_db_path);
    if (sp.has_parent_path() && !sp.parent_path().empty()) {
        fs::create_directories(sp.parent_path(), ec);
    }
    const std::string abs_path = v2PathToUtf8(fs::absolute(sp, ec));
    const std::string& use_path = abs_path.empty() ? staging_db_path : abs_path;

    sqlite3* stage_db = nullptr;
    const int open_rc = sqlite3_open_v2(use_path.c_str(), &stage_db,
                                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                                        stage_vfs->vfsName());
    if (open_rc != SQLITE_OK) {
        Error err = sqliteError(open_rc, stage_db, "exportToEncryptedStagingDb(open)");
        if (stage_db != nullptr) sqlite3_close_v2(stage_db);
        return err;
    }
    configureHardenedSqlite(stage_db);

    {
        struct StageDbGuard {
            sqlite3* db = nullptr;
            ~StageDbGuard() {
                if (db != nullptr) {
                    (void)sqlite3_db_release_memory(db);
                    (void)sqlite3_close_v2(db);
                }
            }
        } guard{stage_db};

        (void)execSql(stage_db, "PRAGMA page_size = 4096;");
        (void)execSql(stage_db, "PRAGMA journal_mode = DELETE;");

        sqlite3_backup* backup = sqlite3_backup_init(stage_db, "main", impl_->db, "main");
        if (backup == nullptr) {
            return sqliteError(sqlite3_errcode(stage_db), stage_db, "exportToEncryptedStagingDb(backup_init)");
        }
        const int step_rc = sqlite3_backup_step(backup, -1);
        const int fin_rc  = sqlite3_backup_finish(backup);
        if (step_rc != SQLITE_DONE) {
            return sqliteError(step_rc, stage_db, "exportToEncryptedStagingDb(backup_step)");
        }
        if (fin_rc != SQLITE_OK) {
            return sqliteError(fin_rc, stage_db, "exportToEncryptedStagingDb(backup_finish)");
        }
    }

    StagedDbSnapshotInfo info;
    Sha256Stream sha;
    const Status stream_st = streamFromEncryptedStagingDb(
        use_path, staging_key, 0,
        [&](ByteView chunk) -> Status {
            info.db_size += chunk.size();
            sha.update(chunk);
            return okStatus();
        });
    if (!stream_st.ok()) return stream_st;
    info.db_sha256 = sha.finish();
    return info;
}

Status ChatStoreV2::streamFromEncryptedStagingDb(
    const std::string& staging_db_path,
    ByteView staging_key,
    uint64_t expected_db_size,
    const std::function<Status(ByteView)>& on_chunk) {
    if (staging_db_path.empty() || staging_key.size() != crypto::kAeadKeySize || !on_chunk) {
        return makeError(ErrorCode::InvalidArgument, "streamFromEncryptedStagingDb: invalid parameters");
    }

    auto vfs_res = AeadVfs::create(crypto::SecretBytes(staging_key));
    if (!vfs_res.ok()) return vfs_res.error();
    sqlite3_vfs* svfs = sqlite3_vfs_find(vfs_res.value()->vfsName());
    if (svfs == nullptr) {
        return makeError(ErrorCode::Internal, "streamFromEncryptedStagingDb: VFS not found");
    }

    std::error_code ec;
    const std::string abs_path = v2PathToUtf8(fs::absolute(v2Utf8Path(staging_db_path), ec));
    const std::string& use_path = abs_path.empty() ? staging_db_path : abs_path;

    const size_t units = (static_cast<size_t>(svfs->szOsFile) + sizeof(std::max_align_t) - 1) /
                         sizeof(std::max_align_t);
    std::vector<std::max_align_t> file_mem(units);
    std::memset(file_mem.data(), 0, units * sizeof(std::max_align_t));
    auto* sfile = reinterpret_cast<sqlite3_file*>(file_mem.data());

    int out_flags = 0;
    const int open_rc = svfs->xOpen(svfs, use_path.c_str(), sfile,
                                    SQLITE_OPEN_READONLY | SQLITE_OPEN_MAIN_DB, &out_flags);
    if (open_rc != SQLITE_OK) {
        return sqliteError(open_rc, nullptr, "streamFromEncryptedStagingDb(xOpen)");
    }
    struct VfsFileGuard {
        sqlite3_file* f = nullptr;
        ~VfsFileGuard() {
            if (f != nullptr && f->pMethods != nullptr) {
                (void)f->pMethods->xClose(f);
            }
        }
    } fguard{sfile};

    sqlite3_int64 logical_sz = 0;
    const int sz_rc = sfile->pMethods->xFileSize(sfile, &logical_sz);
    if (sz_rc != SQLITE_OK || logical_sz <= 0) {
        return sqliteError(sz_rc != SQLITE_OK ? sz_rc : SQLITE_CORRUPT, nullptr,
                           "streamFromEncryptedStagingDb(xFileSize)");
    }
    const uint64_t total_size = static_cast<uint64_t>(logical_sz);
    if (expected_db_size != 0 && total_size != expected_db_size) {
        return makeError(ErrorCode::VerificationFailed, "streamFromEncryptedStagingDb: logical size mismatch");
    }

    constexpr size_t kStreamBufBytes = 16 * kDbPageSizeBytes;  // 64 KiB
    std::vector<uint8_t> buf(kStreamBufBytes);
    uint64_t offset = 0;
    while (offset < total_size) {
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(buf.size(), total_size - offset));
        const int rd_rc = sfile->pMethods->xRead(sfile, buf.data(), static_cast<int>(chunk),
                                                 static_cast<sqlite3_int64>(offset));
        if (rd_rc != SQLITE_OK) {
            crypto::secureZero(buf.data(), buf.size());
            return sqliteError(rd_rc, nullptr, "streamFromEncryptedStagingDb(xRead)");
        }
        const Status cb_st = on_chunk(ByteView(buf.data(), chunk));
        if (!cb_st.ok()) {
            crypto::secureZero(buf.data(), buf.size());
            return cb_st;
        }
        offset += chunk;
    }
    crypto::secureZero(buf.data(), buf.size());
    return okStatus();
}

Status ChatStoreV2::writeEncryptedStagingDbFromStream(
    const std::string& staging_db_path,
    ByteView staging_key,
    uint64_t db_size,
    const crypto::Sha256Digest& expected_sha256,
    const std::function<Status(uint8_t* dst, size_t len)>& read_exact) {
    constexpr uint64_t kMaxBackupDbBytes = 256ull * 1024ull * 1024ull;
    if (staging_db_path.empty() || staging_key.size() != crypto::kAeadKeySize || !read_exact) {
        return makeError(ErrorCode::InvalidArgument, "writeEncryptedStagingDbFromStream: invalid parameters");
    }
    if (db_size < kDbPageSizeBytes || db_size > kMaxBackupDbBytes || (db_size % kDbPageSizeBytes) != 0) {
        return makeError(ErrorCode::Format, "writeEncryptedStagingDbFromStream: invalid SQLite db_size");
    }

    auto vfs_res = AeadVfs::create(crypto::SecretBytes(staging_key));
    if (!vfs_res.ok()) return vfs_res.error();
    sqlite3_vfs* svfs = sqlite3_vfs_find(vfs_res.value()->vfsName());
    if (svfs == nullptr) {
        return makeError(ErrorCode::Internal, "writeEncryptedStagingDbFromStream: VFS not found");
    }

    std::error_code ec;
    const fs::path sp = v2Utf8Path(staging_db_path);
    if (sp.has_parent_path() && !sp.parent_path().empty()) {
        fs::create_directories(sp.parent_path(), ec);
    }
    const std::string abs_path = v2PathToUtf8(fs::absolute(sp, ec));
    const std::string& use_path = abs_path.empty() ? staging_db_path : abs_path;

    {
        const size_t units = (static_cast<size_t>(svfs->szOsFile) + sizeof(std::max_align_t) - 1) /
                             sizeof(std::max_align_t);
        std::vector<std::max_align_t> file_mem(units);
        std::memset(file_mem.data(), 0, units * sizeof(std::max_align_t));
        auto* sfile = reinterpret_cast<sqlite3_file*>(file_mem.data());

        int out_flags = 0;
        const int open_rc = svfs->xOpen(svfs, use_path.c_str(), sfile,
                                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MAIN_DB,
                                        &out_flags);
        if (open_rc != SQLITE_OK) {
            return sqliteError(open_rc, nullptr, "writeEncryptedStagingDbFromStream(xOpen)");
        }
        struct VfsFileGuard {
            sqlite3_file* f = nullptr;
            ~VfsFileGuard() {
                if (f != nullptr && f->pMethods != nullptr) {
                    (void)f->pMethods->xClose(f);
                }
            }
        } fguard{sfile};

        constexpr size_t kStreamBufBytes = 16 * kDbPageSizeBytes;  // 64 KiB
        std::vector<uint8_t> buf(kStreamBufBytes);
        Sha256Stream sha;
        uint64_t offset = 0;
        while (offset < db_size) {
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(buf.size(), db_size - offset));
            const Status rd_st = read_exact(buf.data(), chunk);
            if (!rd_st.ok()) {
                crypto::secureZero(buf.data(), buf.size());
                return rd_st;
            }
            if (offset == 0 && (chunk < 16 || std::memcmp(buf.data(), "SQLite format 3\0", 16) != 0)) {
                crypto::secureZero(buf.data(), buf.size());
                return makeError(ErrorCode::Format, "writeEncryptedStagingDbFromStream: invalid SQLite magic");
            }
            sha.update(ByteView(buf.data(), chunk));
            const int wr_rc = sfile->pMethods->xWrite(sfile, buf.data(), static_cast<int>(chunk),
                                                      static_cast<sqlite3_int64>(offset));
            if (wr_rc != SQLITE_OK) {
                crypto::secureZero(buf.data(), buf.size());
                return sqliteError(wr_rc, nullptr, "writeEncryptedStagingDbFromStream(xWrite)");
            }
            offset += chunk;
        }
        crypto::secureZero(buf.data(), buf.size());

        const crypto::Sha256Digest computed = sha.finish();
        if (!crypto::constantTimeEqual(computed, expected_sha256)) {
            return makeError(ErrorCode::VerificationFailed,
                             "writeEncryptedStagingDbFromStream: DB SHA-256 mismatch");
        }
    }

    // Overime integritu SQLite struktury jeste ve stagingu pred jakymkoli zasahem do zive DB!
    sqlite3* check_db = nullptr;
    const int chk_open = sqlite3_open_v2(use_path.c_str(), &check_db, SQLITE_OPEN_READONLY,
                                         vfs_res.value()->vfsName());
    if (chk_open != SQLITE_OK) {
        Error err = sqliteError(chk_open, check_db, "writeEncryptedStagingDbFromStream(verify_open)");
        if (check_db != nullptr) sqlite3_close_v2(check_db);
        return err;
    }
    configureHardenedSqlite(check_db);
    struct CheckDbGuard {
        sqlite3* db = nullptr;
        ~CheckDbGuard() {
            if (db != nullptr) sqlite3_close_v2(db);
        }
    } cguard{check_db};

    auto qc_stmt = prepareStmt(check_db, "PRAGMA quick_check(1);");
    if (!qc_stmt.ok()) return qc_stmt.error();
    if (sqlite3_step(qc_stmt.value().get()) != SQLITE_ROW ||
        readText(qc_stmt.value().get(), 0) != "ok") {
        return makeError(ErrorCode::Format, "writeEncryptedStagingDbFromStream: SQLite quick_check failed");
    }
    return okStatus();
}

Status ChatStoreV2::replaceFromEncryptedStagingDb(const std::string& staging_db_path, ByteView staging_key) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (staging_db_path.empty() || staging_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "replaceFromEncryptedStagingDb: invalid parameters");
    }

    auto vfs_res = AeadVfs::create(crypto::SecretBytes(staging_key));
    if (!vfs_res.ok()) return vfs_res.error();

    std::error_code ec;
    const std::string abs_path = v2PathToUtf8(fs::absolute(v2Utf8Path(staging_db_path), ec));
    const std::string& use_path = abs_path.empty() ? staging_db_path : abs_path;

    sqlite3* stage_db = nullptr;
    const int open_rc = sqlite3_open_v2(use_path.c_str(), &stage_db, SQLITE_OPEN_READONLY,
                                        vfs_res.value()->vfsName());
    if (open_rc != SQLITE_OK) {
        Error err = sqliteError(open_rc, stage_db, "replaceFromEncryptedStagingDb(open)");
        if (stage_db != nullptr) sqlite3_close_v2(stage_db);
        return err;
    }
    configureHardenedSqlite(stage_db);

    {
        struct StageDbGuard {
            sqlite3* db = nullptr;
            ~StageDbGuard() {
                if (db != nullptr) {
                    (void)sqlite3_db_release_memory(db);
                    (void)sqlite3_close_v2(db);
                }
            }
        } guard{stage_db};

        sqlite3_backup* backup = sqlite3_backup_init(impl_->db, "main", stage_db, "main");
        if (backup == nullptr) {
            return sqliteError(sqlite3_errcode(impl_->db), impl_->db,
                               "replaceFromEncryptedStagingDb(backup_init)");
        }
        const int step_rc = sqlite3_backup_step(backup, -1);
        const int fin_rc  = sqlite3_backup_finish(backup);
        if (step_rc != SQLITE_DONE) {
            return sqliteError(step_rc, impl_->db, "replaceFromEncryptedStagingDb(backup_step)");
        }
        if (fin_rc != SQLITE_OK) {
            return sqliteError(fin_rc, impl_->db, "replaceFromEncryptedStagingDb(backup_finish)");
        }
    }

    // Vynutime prepocitani store_totals/conv_usage/author_usage pri nasledujicim openDb().
    (void)execSql(impl_->db, "DROP TABLE IF EXISTS store_totals;");
    impl_->closeDb();
    return impl_->openDb();
}

Status ChatStoreV2::cryptoShredPathChecked(const std::string& path) {
    if (path.empty()) return okStatus();
    std::error_code ec;
    const fs::path p = v2Utf8Path(path);
    if (!fs::exists(p, ec)) {
        if (ec) {
            return makeError(ErrorCode::Io, "ChatStoreV2: failed to inspect path during crypto-shred");
        }
        return okStatus();
    }
    if (fs::is_regular_file(p, ec)) {
        return cryptoShredFileChecked(p);
    }
    Status first_err = okStatus();
    auto recordErr = [&](Error err) {
        if (first_err.ok()) first_err = std::move(err);
    };
    if (fs::is_directory(p, ec)) {
        std::vector<fs::path> files;
        for (fs::recursive_directory_iterator it(p, ec), end; it != end; it.increment(ec)) {
            if (ec) {
                recordErr(makeError(ErrorCode::Io, "ChatStoreV2: directory iteration failed during crypto-shred"));
                break;
            }
            std::error_code entry_ec;
            if (it->is_regular_file(entry_ec)) {
                files.push_back(it->path());
            }
        }
        for (const auto& f : files) {
            Status st = cryptoShredFileChecked(f);
            if (!st.ok()) recordErr(std::move(st));
        }
        ec.clear();
        fs::remove_all(p, ec);
        if (ec || fs::exists(p, ec)) {
            recordErr(makeError(ErrorCode::Io, "ChatStoreV2: failed to remove directory after crypto-shred"));
        }
        return first_err;
    }
    ec.clear();
    fs::remove_all(p, ec);
    if (ec) {
        return makeError(ErrorCode::Io, "ChatStoreV2: failed to remove path during crypto-shred");
    }
    return okStatus();
}

void ChatStoreV2::cryptoShredPath(const std::string& path) noexcept {
    (void)cryptoShredPathChecked(path);
}

Status ChatStoreV2::cryptoShredAndClose() {
    if (!impl_) return okStatus();
    if (impl_->db != nullptr) {
        (void)execSql(impl_->db, "PRAGMA shrink_memory;");
        impl_->closeDb();
    }
    // Destrukce AeadVfs okamzite odregistruje VFS a vynuluje master_key pres secureZero.
    impl_->vfs.reset();

    Status first_err = okStatus();
    auto record = [&](Status st) {
        if (!st.ok() && first_err.ok()) first_err = std::move(st);
    };
    record(cryptoShredFileChecked(v2Utf8Path(impl_->db_path)));
    record(cryptoShredFileChecked(v2Utf8Path(impl_->db_path + "-journal")));
    record(cryptoShredFileChecked(v2Utf8Path(impl_->db_path + "-wal")));
    record(cryptoShredFileChecked(v2Utf8Path(impl_->db_path + "-shm")));
    return first_err;
}

const std::string& ChatStoreV2::dbPath() const noexcept {
    static const std::string kEmpty;
    return impl_ ? impl_->db_path : kEmpty;
}

Status ChatStoreV2::appendScratchpadRevision(const ScratchpadRevisionRecord& rev) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;
    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    {
        auto ins_res = prepareStmt(impl_->db,
            "INSERT INTO scratchpad_revisions (conv_id, pad_id, version_counter, parent_counter, "
            "origin_device_id, title, text, updated_at_ms, is_conflict_backup) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);");
        if (!ins_res.ok()) {
            rollback();
            return ins_res.error();
        }
        sqlite3_stmt* s = ins_res.value().get();
        bindBlob(s, 1, rev.conv_id);
        bindBlob(s, 2, rev.pad_id);
        sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(rev.version.counter));
        sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(rev.version.parent_counter));
        bindBlob(s, 5, rev.version.origin_device_id);
        bindText(s, 6, rev.title);
        bindText(s, 7, rev.text);
        sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(rev.updated_at_ms));
        sqlite3_bind_int(s, 9, rev.is_conflict_backup ? 1 : 0);

        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "appendScratchpadRevision(insert)");
            rollback();
            return err;
        }
    }

    // Kruhovy buffer: ponechame max kMaxPadRevisions (32) nejnovejsich revizi pro dany pad.
    {
        auto prune_res = prepareStmt(impl_->db,
            "DELETE FROM scratchpad_revisions WHERE conv_id = ?1 AND pad_id = ?2 AND rev_id NOT IN ("
            "SELECT rev_id FROM scratchpad_revisions WHERE conv_id = ?1 AND pad_id = ?2 "
            "ORDER BY rev_id DESC LIMIT ?3);");
        if (!prune_res.ok()) {
            rollback();
            return prune_res.error();
        }
        sqlite3_stmt* s = prune_res.value().get();
        bindBlob(s, 1, rev.conv_id);
        bindBlob(s, 2, rev.pad_id);
        sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(kMaxPadRevisions));

        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "appendScratchpadRevision(prune)");
            rollback();
            return err;
        }
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return okStatus();
}

Result<std::vector<ScratchpadRevisionRecord>> ChatStoreV2::listScratchpadRevisions(const ConversationId& conv_id,
                                                                                   const PadId& pad_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT rev_id, conv_id, pad_id, version_counter, parent_counter, origin_device_id, "
        "title, text, updated_at_ms, is_conflict_backup "
        "FROM scratchpad_revisions WHERE conv_id = ?1 AND pad_id = ?2 ORDER BY rev_id DESC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, conv_id);
    bindBlob(s, 2, pad_id);

    std::vector<ScratchpadRevisionRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        ScratchpadRevisionRecord r;
        r.rev_id = sqlite3_column_int64(s, 0);
        if (!readFixedBlob(s, 1, r.conv_id) || !readFixedBlob(s, 2, r.pad_id) ||
            !readFixedBlob(s, 5, r.version.origin_device_id)) {
            return makeError(ErrorCode::Format, "invalid scratchpad_revision row");
        }
        r.version.counter        = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        r.version.parent_counter = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        r.title                  = readText(s, 6);
        r.text                   = readText(s, 7);
        r.updated_at_ms          = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
        r.is_conflict_backup     = sqlite3_column_int(s, 9) != 0;
        out.push_back(std::move(r));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listScratchpadRevisions");
    return out;
}

// --- Skupiny a historie rosteru ------------------------------------------------------------------

Status ChatStoreV2::saveGroupRoster(const GroupRosterPayload& roster, uint64_t updated_at_ms) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (roster.members.empty() || roster.members.size() > kMaxGroupMembers) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: group roster member count out of range");
    }

    auto hash_res = rosterHash(roster);
    if (!hash_res.ok()) return hash_res.error();
    auto cbor_val_res = encodeGroupRosterPayload(roster);
    if (!cbor_val_res.ok()) return cbor_val_res.error();
    const std::vector<uint8_t> cbor_bytes = codec::encodeCbor(cbor_val_res.value());

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;
    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    {
        auto ex_res = prepareStmt(impl_->db, "SELECT 1 FROM groups WHERE group_id = ?1;");
        if (!ex_res.ok()) {
            rollback();
            return ex_res.error();
        }
        bindBlob(ex_res.value().get(), 1, roster.group_id);
        const int ex_rc = sqlite3_step(ex_res.value().get());
        if (ex_rc == SQLITE_DONE) {
            auto cnt_res = impl_->queryCounterU64("SELECT COUNT(*) FROM groups;");
            if (!cnt_res.ok()) {
                rollback();
                return cnt_res.error();
            }
            if (cnt_res.value() >= kMaxTrackedGroups) {
                rollback();
                return makeError(ErrorCode::Busy, "ChatStoreV2: tracked group limit reached");
            }
        } else if (ex_rc != SQLITE_ROW) {
            Error err = sqliteError(ex_rc, impl_->db, "saveGroupRoster(exists)");
            rollback();
            return err;
        }
    }

    {
        auto grp_res = prepareStmt(impl_->db,
            "INSERT INTO groups (group_id, latest_version, name, updated_at_ms) VALUES (?1, ?2, ?3, ?4) "
            "ON CONFLICT(group_id) DO UPDATE SET "
            "latest_version = MAX(groups.latest_version, excluded.latest_version), "
            "name = CASE WHEN excluded.latest_version >= groups.latest_version THEN excluded.name ELSE groups.name END, "
            "updated_at_ms = MAX(groups.updated_at_ms, excluded.updated_at_ms);");
        if (!grp_res.ok()) {
            rollback();
            return grp_res.error();
        }
        sqlite3_stmt* s = grp_res.value().get();
        bindBlob(s, 1, roster.group_id);
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(roster.version));
        bindText(s, 3, roster.name);
        sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(updated_at_ms));
        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "saveGroupRoster(groups)");
            rollback();
            return err;
        }
    }

    {
        auto hist_res = prepareStmt(impl_->db,
            "INSERT OR REPLACE INTO group_roster_history (group_id, version, roster_hash, roster_cbor) "
            "VALUES (?1, ?2, ?3, ?4);");
        if (!hist_res.ok()) {
            rollback();
            return hist_res.error();
        }
        sqlite3_stmt* s = hist_res.value().get();
        bindBlob(s, 1, roster.group_id);
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(roster.version));
        bindBlob(s, 3, hash_res.value());
        bindBlob(s, 4, cbor_bytes);
        const int rc = sqlite3_step(s);
        if (rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "saveGroupRoster(history)");
            rollback();
            return err;
        }
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return okStatus();
}

Result<bool> ChatStoreV2::applyGroupRosterAtomic(const GroupRosterPayload& roster,
                                                 const ConversationRecord& conv,
                                                 const std::optional<MessageFrameV2>& msg,
                                                 uint64_t now_ms,
                                                 bool increment_unread) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;
    if (roster.members.empty() || roster.members.size() > kMaxGroupMembers) {
        return makeError(ErrorCode::InvalidArgument, "ChatStoreV2: group roster member count out of range");
    }

    auto hash_res = rosterHash(roster);
    if (!hash_res.ok()) return hash_res.error();
    auto cbor_val_res = encodeGroupRosterPayload(roster);
    if (!cbor_val_res.ok()) return cbor_val_res.error();
    const std::vector<uint8_t> cbor_bytes = codec::encodeCbor(cbor_val_res.value());

    st = execSql(impl_->db, "BEGIN IMMEDIATE;");
    if (!st.ok()) return st;
    auto rollback = [&]() { (void)execSql(impl_->db, "ROLLBACK;"); };

    {
        auto ex_res = prepareStmt(impl_->db, "SELECT 1 FROM groups WHERE group_id = ?1;");
        if (!ex_res.ok()) {
            rollback();
            return ex_res.error();
        }
        bindBlob(ex_res.value().get(), 1, roster.group_id);
        const int ex_rc = sqlite3_step(ex_res.value().get());
        if (ex_rc == SQLITE_DONE) {
            auto cnt_res = impl_->queryCounterU64("SELECT COUNT(*) FROM groups;");
            if (!cnt_res.ok()) {
                rollback();
                return cnt_res.error();
            }
            if (cnt_res.value() >= kMaxTrackedGroups) {
                rollback();
                return makeError(ErrorCode::Busy, "ChatStoreV2: tracked group limit reached");
            }
        } else if (ex_rc != SQLITE_ROW) {
            Error err = sqliteError(ex_rc, impl_->db, "applyGroupRosterAtomic(exists)");
            rollback();
            return err;
        }
    }

    {
        auto grp_res = prepareStmt(impl_->db,
            "INSERT INTO groups (group_id, latest_version, name, updated_at_ms) VALUES (?1, ?2, ?3, ?4) "
            "ON CONFLICT(group_id) DO UPDATE SET "
            "latest_version = MAX(groups.latest_version, excluded.latest_version), "
            "name = CASE WHEN excluded.latest_version >= groups.latest_version THEN excluded.name ELSE groups.name END, "
            "updated_at_ms = MAX(groups.updated_at_ms, excluded.updated_at_ms);");
        if (!grp_res.ok()) {
            rollback();
            return grp_res.error();
        }
        sqlite3_stmt* s = grp_res.value().get();
        bindBlob(s, 1, roster.group_id);
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(roster.version));
        bindText(s, 3, roster.name);
        sqlite3_bind_int64(s, 4, static_cast<sqlite3_int64>(now_ms));
        if (const int rc = sqlite3_step(s); rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "applyGroupRosterAtomic(groups)");
            rollback();
            return err;
        }
    }

    {
        auto hist_res = prepareStmt(impl_->db,
            "INSERT OR REPLACE INTO group_roster_history (group_id, version, roster_hash, roster_cbor) "
            "VALUES (?1, ?2, ?3, ?4);");
        if (!hist_res.ok()) {
            rollback();
            return hist_res.error();
        }
        sqlite3_stmt* s = hist_res.value().get();
        bindBlob(s, 1, roster.group_id);
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(roster.version));
        bindBlob(s, 3, hash_res.value());
        bindBlob(s, 4, cbor_bytes);
        if (const int rc = sqlite3_step(s); rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "applyGroupRosterAtomic(history)");
            rollback();
            return err;
        }
    }

    {
        auto conv_res = prepareStmt(impl_->db,
            "INSERT INTO conversations (conv_id, kind, title, peer_user_fp, archived, unread_count, last_sent_at_ms, muted_until_ms) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) "
            "ON CONFLICT(conv_id) DO UPDATE SET "
            "kind = excluded.kind, title = excluded.title, "
            "last_sent_at_ms = MAX(conversations.last_sent_at_ms, excluded.last_sent_at_ms);");
        if (!conv_res.ok()) {
            rollback();
            return conv_res.error();
        }
        sqlite3_stmt* s = conv_res.value().get();
        bindBlob(s, 1, conv.conv_id);
        sqlite3_bind_int(s, 2, static_cast<int>(conv.kind));
        bindText(s, 3, conv.title);
        if (conv.peer_user_fp.has_value()) {
            bindBlob(s, 4, *conv.peer_user_fp);
        } else {
            sqlite3_bind_null(s, 4);
        }
        sqlite3_bind_int(s, 5, conv.archived ? 1 : 0);
        sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(conv.unread_count));
        sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(conv.last_sent_at_ms));
        sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(conv.muted_until_ms));
        if (const int rc = sqlite3_step(s); rc != SQLITE_DONE) {
            Error err = sqliteError(rc, impl_->db, "applyGroupRosterAtomic(conversation)");
            rollback();
            return err;
        }
    }

    bool msg_inserted = false;
    if (msg.has_value()) {
        auto ins_res = impl_->insertMessageInTx(*msg, now_ms, increment_unread);
        if (!ins_res.ok()) {
            rollback();
            return ins_res.error();
        }
        msg_inserted = ins_res.value();
    }

    st = execSql(impl_->db, "COMMIT;");
    if (!st.ok()) {
        rollback();
        return st;
    }
    return msg_inserted;
}

Result<std::optional<GroupRecord>> ChatStoreV2::getGroup(const ConversationId& group_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT group_id, latest_version, name, updated_at_ms FROM groups WHERE group_id = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, group_id);

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<GroupRecord>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getGroup");

    GroupRecord g;
    if (!readFixedBlob(s, 0, g.group_id)) return makeError(ErrorCode::Format, "invalid group_id");
    g.latest_version = static_cast<uint64_t>(sqlite3_column_int64(s, 1));
    g.name           = readText(s, 2);
    g.updated_at_ms  = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
    return std::optional<GroupRecord>(std::move(g));
}

Result<std::vector<GroupRecord>> ChatStoreV2::listAllGroups() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT group_id, latest_version, name, updated_at_ms FROM groups ORDER BY group_id ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<GroupRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        GroupRecord g;
        if (!readFixedBlob(s, 0, g.group_id)) return makeError(ErrorCode::Format, "invalid group_id");
        g.latest_version = static_cast<uint64_t>(sqlite3_column_int64(s, 1));
        g.name           = readText(s, 2);
        g.updated_at_ms  = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
        out.push_back(std::move(g));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listAllGroups");
    return out;
}

Result<std::optional<GroupRosterPayload>> ChatStoreV2::getGroupRoster(const ConversationId& group_id, uint64_t version) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT roster_cbor FROM group_roster_history WHERE group_id = ?1 AND version = ?2;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, group_id);
    sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(version));

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<GroupRosterPayload>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getGroupRoster");

    const std::vector<uint8_t> raw = readVarBlob(s, 0);
    auto cbor_res = codec::decodeCbor(raw);
    if (!cbor_res.ok()) return cbor_res.error();
    auto roster_res = decodeGroupRosterPayload(cbor_res.value());
    if (!roster_res.ok()) return roster_res.error();
    return std::optional<GroupRosterPayload>(std::move(roster_res.value()));
}

// --- Metadata priloh (blobs_meta) ----------------------------------------------------------------

Status ChatStoreV2::upsertBlobMeta(const BlobMetaRecord& meta) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "INSERT INTO blobs_meta (blob_id, sha256, size_bytes, media_kind, mime, filename, mode, state, bytes_done, ref_count) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) "
        "ON CONFLICT(blob_id) DO UPDATE SET "
        "sha256 = excluded.sha256, size_bytes = excluded.size_bytes, media_kind = excluded.media_kind, "
        "mime = excluded.mime, filename = excluded.filename, mode = excluded.mode, "
        "state = excluded.state, bytes_done = excluded.bytes_done, ref_count = excluded.ref_count;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    bindBlob(s, 1, meta.blob_id);
    bindBlob(s, 2, meta.sha256);
    sqlite3_bind_int64(s, 3, static_cast<sqlite3_int64>(meta.size_bytes));
    bindText(s, 4, meta.media_kind);
    bindText(s, 5, meta.mime);
    bindText(s, 6, meta.filename);
    bindText(s, 7, meta.mode);
    bindText(s, 8, meta.state);
    sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(meta.bytes_done));
    sqlite3_bind_int64(s, 10, meta.ref_count);

    const int rc = sqlite3_step(s);
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "upsertBlobMeta");
    return okStatus();
}

Result<std::optional<BlobMetaRecord>> ChatStoreV2::getBlobMeta(const BlobId& blob_id) {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT blob_id, sha256, size_bytes, media_kind, mime, filename, mode, state, bytes_done, ref_count "
        "FROM blobs_meta WHERE blob_id = ?1;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();
    bindBlob(s, 1, blob_id);

    const int rc = sqlite3_step(s);
    if (rc == SQLITE_DONE) return std::optional<BlobMetaRecord>{};
    if (rc != SQLITE_ROW) return sqliteError(rc, impl_->db, "getBlobMeta");

    BlobMetaRecord m;
    if (!readFixedBlob(s, 0, m.blob_id) || !readFixedBlob(s, 1, m.sha256)) {
        return makeError(ErrorCode::Format, "invalid blobs_meta row");
    }
    m.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(s, 2));
    m.media_kind = readText(s, 3);
    m.mime       = readText(s, 4);
    m.filename   = readText(s, 5);
    m.mode       = readText(s, 6);
    m.state      = readText(s, 7);
    m.bytes_done = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
    m.ref_count  = sqlite3_column_int64(s, 9);
    return std::optional<BlobMetaRecord>(std::move(m));
}

Result<std::vector<BlobMetaRecord>> ChatStoreV2::listPendingBlobs() {
    Status st = impl_->requireOpen();
    if (!st.ok()) return st;

    auto stmt_res = prepareStmt(impl_->db,
        "SELECT blob_id, sha256, size_bytes, media_kind, mime, filename, mode, state, bytes_done, ref_count "
        "FROM blobs_meta WHERE state != 'ready' ORDER BY blob_id ASC;");
    if (!stmt_res.ok()) return stmt_res.error();
    sqlite3_stmt* s = stmt_res.value().get();

    std::vector<BlobMetaRecord> out;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        BlobMetaRecord m;
        if (!readFixedBlob(s, 0, m.blob_id) || !readFixedBlob(s, 1, m.sha256)) {
            return makeError(ErrorCode::Format, "invalid blobs_meta row");
        }
        m.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(s, 2));
        m.media_kind = readText(s, 3);
        m.mime       = readText(s, 4);
        m.filename   = readText(s, 5);
        m.mode       = readText(s, 6);
        m.state      = readText(s, 7);
        m.bytes_done = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
        m.ref_count  = sqlite3_column_int64(s, 9);
        out.push_back(std::move(m));
    }
    if (rc != SQLITE_DONE) return sqliteError(rc, impl_->db, "listPendingBlobs");
    return out;
}

// =================================================================================================
// BlobStoreV2
// =================================================================================================

struct BlobStoreV2::Impl {
    mutable std::shared_mutex rw_mutex;
    bool                      shredded = false;
    std::string               blobs_dir;
    crypto::SecretBytes       master_key;

    std::string partPath(const BlobId& blob_id) const {
        return v2PathToUtf8(v2Utf8Path(blobs_dir) / (toHex(blob_id) + ".part"));
    }

    std::string blobPath(const BlobId& blob_id) const {
        return v2PathToUtf8(v2Utf8Path(blobs_dir) / (toHex(blob_id) + ".blob"));
    }
};

BlobStoreV2::BlobStoreV2(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
BlobStoreV2::~BlobStoreV2() = default;

Result<std::unique_ptr<BlobStoreV2>> BlobStoreV2::open(const std::string& base_dir, crypto::SecretBytes master_key) {
    if (base_dir.empty()) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: base_dir is empty");
    }
    if (master_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: master_key must be 32 bytes");
    }

    constexpr std::string_view kBlobRootDomain = "apchat-v2-blob/1";
    const ByteView blob_domain_info(reinterpret_cast<const uint8_t*>(kBlobRootDomain.data()),
                                    kBlobRootDomain.size());
    auto derived_root = crypto::hkdfSha256(ByteView{}, master_key.view(), blob_domain_info, crypto::kAeadKeySize);
    crypto::secureZero(master_key.data(), master_key.size());
    master_key = crypto::SecretBytes{};
    if (!derived_root.ok()) {
        return derived_root.error();
    }

    const fs::path blobs_path = v2Utf8Path(base_dir) / "blobs";
    std::error_code ec;
    fs::create_directories(blobs_path, ec);
    if (ec) {
        return makeError(ErrorCode::Io, "BlobStoreV2: cannot create blobs directory");
    }
#if !defined(_WIN32)
    (void)::chmod(blobs_path.c_str(), 0700);
#endif

    auto impl        = std::make_unique<Impl>();
    impl->blobs_dir  = v2PathToUtf8(blobs_path);
    impl->master_key = std::move(derived_root.value());
    return std::unique_ptr<BlobStoreV2>(new BlobStoreV2(std::move(impl)));
}

Status BlobStoreV2::writeChunk(const BlobId& blob_id, uint64_t offset, ByteView data, bool is_final) {
    std::shared_lock<std::shared_mutex> lock(impl_->rw_mutex);
    if (impl_->shredded) {
        return makeError(ErrorCode::Io, "BlobStoreV2: store has been wiped");
    }
    if ((offset % kBlobChunkPlainBytes) != 0) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: offset must be 48 KiB aligned");
    }
    if (data.size() > kBlobChunkPlainBytes) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: chunk exceeds 48 KiB");
    }
    if (!is_final && data.size() != kBlobChunkPlainBytes) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: non-final chunk must be exactly 48 KiB");
    }
    if (offset > kMaxBlobSizeBytes || data.size() > kMaxBlobSizeBytes - offset) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: blob exceeds max size");
    }

    const uint64_t chunk_idx     = offset / kBlobChunkPlainBytes;
    const uint64_t expected_phys = chunk_idx * kBlobChunkEncBytes;
    const std::string path       = impl_->partPath(blob_id);

    FileGuard fg(fopenUtf8(path, "r+b"));
    if (fg.fp == nullptr) {
        if (offset != 0) {
            return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: cannot write non-zero offset to missing .part");
        }
        fg.fp = fopenUtf8(path, "w+b");
        if (fg.fp == nullptr) {
            return makeError(ErrorCode::Io, "BlobStoreV2: cannot create .part file");
        }
    }

    auto cur_size_res = fileSizeOf(fg.fp);
    if (!cur_size_res.ok()) return cur_size_res.error();
    if (cur_size_res.value() < expected_phys) {
        return makeError(ErrorCode::InvalidArgument, "BlobStoreV2: chunk offset leaves a gap in .part");
    }

    auto key_res = deriveBlobKey(impl_->master_key.view(), blob_id);
    if (!key_res.ok()) return key_res.error();

    std::array<uint8_t, kBlobChunkNonceBytes> nonce{};
    Status rng_st = crypto::randomBytes(nonce);
    if (!rng_st.ok()) return rng_st;

    const std::vector<uint8_t> aad = makeBlobChunkAad(blob_id, chunk_idx, is_final);
    auto seal_res = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), nonce, aad, data);
    if (!seal_res.ok()) return seal_res.error();

    if (seekFile(fg.fp, expected_phys) != 0) {
        return makeError(ErrorCode::Io, "BlobStoreV2: seek failed");
    }
    if (std::fwrite(nonce.data(), 1, nonce.size(), fg.fp) != nonce.size() ||
        std::fwrite(seal_res.value().data(), 1, seal_res.value().size(), fg.fp) != seal_res.value().size()) {
        return makeError(ErrorCode::Io, "BlobStoreV2: write failed");
    }

    const uint64_t new_end = expected_phys + nonce.size() + seal_res.value().size();
    if (is_final && cur_size_res.value() > new_end) {
        std::fflush(fg.fp);
#if !defined(_WIN32)
        if (::ftruncate(fileno(fg.fp), static_cast<off_t>(new_end)) != 0) {
            return makeError(ErrorCode::Io, "BlobStoreV2: ftruncate failed");
        }
#else
        if (_chsize_s(_fileno(fg.fp), static_cast<__int64>(new_end)) != 0) {
            return makeError(ErrorCode::Io, "BlobStoreV2: _chsize_s failed");
        }
#endif
    }

    syncAndRestrict(fg.fp, path);
    return okStatus();
}

Status BlobStoreV2::finalizeBlob(const BlobId& blob_id, const crypto::Sha256Digest& expected_sha256) {
    std::shared_lock<std::shared_mutex> lock(impl_->rw_mutex);
    if (impl_->shredded) {
        return makeError(ErrorCode::Io, "BlobStoreV2: store has been wiped");
    }
    const std::string part_path = impl_->partPath(blob_id);
    const std::string blob_path = impl_->blobPath(blob_id);

    FileGuard fg(fopenUtf8(part_path, "rb"));
    if (fg.fp == nullptr) {
        return makeError(ErrorCode::NotFound, "BlobStoreV2: .part file not found");
    }

    auto size_res = fileSizeOf(fg.fp);
    if (!size_res.ok()) return size_res.error();
    auto layout_res = parseBlobLayout(size_res.value());
    if (!layout_res.ok()) return layout_res.error();
    const BlobLayout layout = layout_res.value();

    auto key_res = deriveBlobKey(impl_->master_key.view(), blob_id);
    if (!key_res.ok()) return key_res.error();

    Sha256Stream sha;
    std::vector<uint8_t> enc_buf(kBlobChunkEncBytes);
    for (uint64_t c = 0; c <= layout.last_chunk_idx; ++c) {
        const bool   is_final  = (c == layout.last_chunk_idx);
        const size_t phys_len  = is_final ? layout.last_phys_len : kBlobChunkEncBytes;
        const uint64_t phys_of = c * kBlobChunkEncBytes;

        if (seekFile(fg.fp, phys_of) != 0) {
            return makeError(ErrorCode::Io, "BlobStoreV2: seek failed during finalize");
        }
        if (std::fread(enc_buf.data(), 1, phys_len, fg.fp) != phys_len) {
            return makeError(ErrorCode::Io, "BlobStoreV2: read failed during finalize");
        }

        const ByteView nonce(enc_buf.data(), kBlobChunkNonceBytes);
        const ByteView ct_tag(enc_buf.data() + kBlobChunkNonceBytes, phys_len - kBlobChunkNonceBytes);
        const std::vector<uint8_t> aad = makeBlobChunkAad(blob_id, c, is_final);

        auto plain_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), nonce, aad, ct_tag);
        if (!plain_res.ok()) {
            return makeError(ErrorCode::VerificationFailed, "BlobStoreV2: chunk AEAD verification failed");
        }
        ScopedZeroSecret zero_plain{plain_res.value()};
        if (!plain_res.value().empty()) {
            sha.update(plain_res.value().view());
        }
    }

    const crypto::Sha256Digest computed = sha.finish();
    if (!crypto::constantTimeEqual(computed, expected_sha256)) {
        return makeError(ErrorCode::VerificationFailed, "BlobStoreV2: cumulative SHA-256 mismatch");
    }

    // Zavreme deskriptor pred atomickym rename.
    std::fclose(fg.fp);
    fg.fp = nullptr;

    std::error_code ec;
    fs::rename(v2Utf8Path(part_path), v2Utf8Path(blob_path), ec);
    if (ec) {
        return makeError(ErrorCode::Io, "BlobStoreV2: atomic rename(.part -> .blob) failed");
    }
    return okStatus();
}

Result<size_t> BlobStoreV2::readAt(const BlobId& blob_id, uint64_t offset, std::span<uint8_t> out) const {
    std::shared_lock<std::shared_mutex> lock(impl_->rw_mutex);
    if (impl_->shredded) {
        return makeError(ErrorCode::Io, "BlobStoreV2: store has been wiped");
    }
    const std::string blob_path = impl_->blobPath(blob_id);
    FileGuard fg(fopenUtf8(blob_path, "rb"));
    if (fg.fp == nullptr) {
        return makeError(ErrorCode::NotFound, "BlobStoreV2: .blob file not found");
    }

    auto size_res = fileSizeOf(fg.fp);
    if (!size_res.ok()) return size_res.error();
    auto layout_res = parseBlobLayout(size_res.value());
    if (!layout_res.ok()) return layout_res.error();
    const BlobLayout layout = layout_res.value();

    if (offset >= layout.total_plain_size || out.empty()) {
        return size_t{0};
    }

    const uint64_t to_read = std::min<uint64_t>(out.size(), layout.total_plain_size - offset);
    auto key_res = deriveBlobKey(impl_->master_key.view(), blob_id);
    if (!key_res.ok()) return key_res.error();

    std::vector<uint8_t> enc_buf(kBlobChunkEncBytes);
    uint64_t copied = 0;
    while (copied < to_read) {
        const uint64_t cur_ofst     = offset + copied;
        const uint64_t chunk_idx    = cur_ofst / kBlobChunkPlainBytes;
        const size_t   off_in_chunk = static_cast<size_t>(cur_ofst % kBlobChunkPlainBytes);
        const bool     is_final     = (chunk_idx == layout.last_chunk_idx);
        const size_t   phys_len     = is_final ? layout.last_phys_len : kBlobChunkEncBytes;

        if (seekFile(fg.fp, chunk_idx * kBlobChunkEncBytes) != 0) {
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::Io, "BlobStoreV2: seek failed in readAt");
        }
        if (std::fread(enc_buf.data(), 1, phys_len, fg.fp) != phys_len) {
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::Io, "BlobStoreV2: read failed in readAt");
        }

        const ByteView nonce(enc_buf.data(), kBlobChunkNonceBytes);
        const ByteView ct_tag(enc_buf.data() + kBlobChunkNonceBytes, phys_len - kBlobChunkNonceBytes);
        const std::vector<uint8_t> aad = makeBlobChunkAad(blob_id, chunk_idx, is_final);

        auto plain_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), nonce, aad, ct_tag);
        if (!plain_res.ok()) {
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::VerificationFailed, "BlobStoreV2: tamper detected in readAt");
        }
        ScopedZeroSecret zero_plain{plain_res.value()};

        const size_t avail_in_chunk = plain_res.value().size() - off_in_chunk;
        const size_t take = static_cast<size_t>(std::min<uint64_t>(to_read - copied, avail_in_chunk));
        std::memcpy(out.data() + copied, plain_res.value().data() + off_in_chunk, take);
        copied += take;
    }

    return static_cast<size_t>(copied);
}

Result<uint64_t> BlobStoreV2::partPlainSize(const BlobId& blob_id) const {
    const std::string path = impl_->partPath(blob_id);
    FileGuard fg(fopenUtf8(path, "rb"));
    if (fg.fp == nullptr) return uint64_t{0};
    auto size_res = fileSizeOf(fg.fp);
    if (!size_res.ok()) return size_res.error();
    if (size_res.value() == 0) return uint64_t{0};
    auto layout_res = parseBlobLayout(size_res.value());
    if (!layout_res.ok()) return layout_res.error();
    return layout_res.value().total_plain_size;
}

Result<uint64_t> BlobStoreV2::blobPlainSize(const BlobId& blob_id) const {
    const std::string path = impl_->blobPath(blob_id);
    FileGuard fg(fopenUtf8(path, "rb"));
    if (fg.fp == nullptr) return makeError(ErrorCode::NotFound, "BlobStoreV2: blob not found");
    auto size_res = fileSizeOf(fg.fp);
    if (!size_res.ok()) return size_res.error();
    auto layout_res = parseBlobLayout(size_res.value());
    if (!layout_res.ok()) return layout_res.error();
    return layout_res.value().total_plain_size;
}

bool BlobStoreV2::hasBlob(const BlobId& blob_id) const {
    std::error_code ec;
    return fs::is_regular_file(v2Utf8Path(impl_->blobPath(blob_id)), ec);
}

Result<std::vector<BlobId>> BlobStoreV2::listBlobIds() const {
    std::vector<BlobId> out;
    std::error_code ec;
    const fs::path bdir = v2Utf8Path(impl_->blobs_dir);
    if (!fs::exists(bdir, ec)) return out;
    for (const auto& entry : fs::directory_iterator(bdir, ec)) {
        if (ec) return makeError(ErrorCode::Io, "BlobStoreV2: cannot iterate blobs dir");
        if (!entry.is_regular_file(ec)) continue;
        const fs::path p = entry.path();
        if (p.extension() != ".blob") continue;
        const std::string stem = v2PathToUtf8(p.stem());
        if (stem.size() != BlobId{}.size() * 2) continue;
        BlobId id{};
        bool ok = true;
        for (size_t i = 0; i < id.size(); ++i) {
            if (!parseHexBytePair(stem[2 * i], stem[2 * i + 1], id[i])) {
                ok = false;
                break;
            }
        }
        if (ok) out.push_back(id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

Status BlobStoreV2::removeBlob(const BlobId& blob_id) {
    return cryptoShredFileChecked(v2Utf8Path(impl_->blobPath(blob_id)));
}

Status BlobStoreV2::removePart(const BlobId& blob_id) {
    return cryptoShredFileChecked(v2Utf8Path(impl_->partPath(blob_id)));
}

Status BlobStoreV2::cryptoShredAll() {
    if (!impl_) return okStatus();
    std::unique_lock<std::shared_mutex> lock(impl_->rw_mutex);
    impl_->shredded = true;
    if (!impl_->master_key.empty()) {
        crypto::secureZero(impl_->master_key.data(), impl_->master_key.size());
        impl_->master_key = crypto::SecretBytes{};
    }
    return ChatStoreV2::cryptoShredPathChecked(impl_->blobs_dir);
}

const std::string& BlobStoreV2::blobsDir() const noexcept {
    return impl_->blobs_dir;
}

}  // namespace apchat::v2
