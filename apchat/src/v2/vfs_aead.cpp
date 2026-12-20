// @component apchat_store_v2
// @purpose   Implementace SQLite 3 AES-256-GCM 4 KiB VFS nad ithaca::crypto (zero-plaintext pro DB i journal/WAL).
// @depends   core, crypto
// @thread    worker
#include <apchat/v2/vfs_aead.h>

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace apchat::v2 {
namespace {

constexpr char   kAadPrefix[16] = {'a', 'p', 'c', 'h', 'a', 't', '-', 'd', 'b', '-', 'p', 'a', 'g', 'e', '/', '2'};
constexpr size_t kAadSize       = 16 + 1 + 1 + 8;  // 26 B
constexpr uint64_t kHeaderPageIndex = std::numeric_limits<uint64_t>::max();

std::atomic<uint64_t> g_vfs_counter{1};

void writeBe64(uint8_t* dst, uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

uint64_t readBe64(const uint8_t* src) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(src[i]);
    }
    return v;
}

uint32_t readBe32(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

std::array<uint8_t, kAadSize> makePageAad(DbFileRole role, uint64_t page_idx) noexcept {
    std::array<uint8_t, kAadSize> aad{};
    std::memcpy(aad.data(), kAadPrefix, sizeof(kAadPrefix));
    aad[16] = 0x00;
    aad[17] = static_cast<uint8_t>(role);
    writeBe64(aad.data() + 18, page_idx);
    return aad;
}

DbFileRole roleFromOpenFlags(int flags) noexcept {
    if ((flags & SQLITE_OPEN_MAIN_DB) != 0) return DbFileRole::MainDb;
    if ((flags & SQLITE_OPEN_MAIN_JOURNAL) != 0) return DbFileRole::MainJournal;
    if ((flags & SQLITE_OPEN_WAL) != 0) return DbFileRole::Wal;
    return DbFileRole::Other;
}

struct VfsContext {
    sqlite3_vfs*        base_vfs = nullptr;
    crypto::SecretBytes master_key;
    std::string         name;
    sqlite3_vfs         vfs{};
    bool                registered = false;
};

struct AeadFile {
    sqlite3_file base{};
    VfsContext*  ctx      = nullptr;
    DbFileRole   role     = DbFileRole::MainDb;
    bool         writable = false;
};

constexpr size_t alignedAeadFileSize() noexcept {
    constexpr size_t kAlign = alignof(std::max_align_t);
    return (sizeof(AeadFile) + kAlign - 1) & ~(kAlign - 1);
}

sqlite3_file* innerFile(AeadFile* f) noexcept {
    return reinterpret_cast<sqlite3_file*>(reinterpret_cast<uint8_t*>(f) + alignedAeadFileSize());
}

sqlite3_int64 physicalOffsetForDataPage(DbFileRole role, uint64_t page_idx) noexcept {
    const uint64_t slot = (role == DbFileRole::MainDb) ? page_idx : (page_idx + 1);
    return static_cast<sqlite3_int64>(slot * kDbEncryptedPageBytes);
}

int readAndDecryptPage(AeadFile* f, uint64_t page_idx, sqlite3_int64 phys_offset, uint8_t* out_plain_4096) {
    sqlite3_file* inner = innerFile(f);
    std::array<uint8_t, kDbEncryptedPageBytes> record{};
    const int rc = inner->pMethods->xRead(inner, record.data(), static_cast<int>(record.size()), phys_offset);
    if (rc == SQLITE_IOERR_SHORT_READ) {
        return SQLITE_CORRUPT;
    }
    if (rc != SQLITE_OK) {
        return rc;
    }

    const auto aad = makePageAad(f->role, page_idx);
    const crypto::ByteView nonce(record.data(), kDbPageNonceBytes);
    const crypto::ByteView ct_and_tag(record.data() + kDbPageNonceBytes, kDbPageSizeBytes + kDbPageTagBytes);

    auto open_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, f->ctx->master_key.view(), nonce, aad, ct_and_tag);
    if (!open_res.ok() || open_res.value().size() != kDbPageSizeBytes) {
        return SQLITE_CORRUPT;
    }

    std::memcpy(out_plain_4096, open_res.value().data(), kDbPageSizeBytes);
    return SQLITE_OK;
}

int encryptAndWritePage(AeadFile* f, uint64_t page_idx, sqlite3_int64 phys_offset, const uint8_t* plain_4096) {
    std::array<uint8_t, kDbPageNonceBytes> nonce{};
    if (!crypto::randomBytes(nonce).ok()) {
        return SQLITE_IOERR_WRITE;
    }

    const auto aad = makePageAad(f->role, page_idx);
    auto seal_res = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, f->ctx->master_key.view(), nonce, aad,
                                     crypto::ByteView(plain_4096, kDbPageSizeBytes));
    if (!seal_res.ok() || seal_res.value().size() != kDbPageSizeBytes + kDbPageTagBytes) {
        return SQLITE_IOERR_WRITE;
    }

    std::array<uint8_t, kDbEncryptedPageBytes> record{};
    std::memcpy(record.data(), nonce.data(), kDbPageNonceBytes);
    std::memcpy(record.data() + kDbPageNonceBytes, seal_res.value().data(), seal_res.value().size());

    sqlite3_file* inner = innerFile(f);
    return inner->pMethods->xWrite(inner, record.data(), static_cast<int>(record.size()), phys_offset);
}

int writeLogicalSizeHeader(AeadFile* f, uint64_t logical_size) {
    std::array<uint8_t, kDbPageSizeBytes> hdr{};
    writeBe64(hdr.data(), logical_size);
    const int rc = encryptAndWritePage(f, kHeaderPageIndex, 0, hdr.data());
    crypto::secureZero(hdr.data(), hdr.size());
    return rc;
}

int loadLogicalSize(AeadFile* f, uint64_t& out_logical_size) {
    sqlite3_file* inner = innerFile(f);
    sqlite3_int64 phys_size = 0;
    const int rc = inner->pMethods->xFileSize(inner, &phys_size);
    if (rc != SQLITE_OK) return rc;
    if (phys_size < 0) return SQLITE_CORRUPT;
    if (phys_size == 0) {
        out_logical_size = 0;
        return SQLITE_OK;
    }

    const uint64_t u_phys      = static_cast<uint64_t>(phys_size);
    const uint64_t num_blocks  = u_phys / kDbEncryptedPageBytes;
    const uint64_t tail_bytes  = u_phys % kDbEncryptedPageBytes;

    if (f->role == DbFileRole::MainDb) {
        if (num_blocks == 0) {
            return SQLITE_CORRUPT;
        }
        if (tail_bytes != 0) {
            // M-07: Pad pred xSync zanechal nezarovnany koncovy fragment AEAD stranky.
            // Overime autentizovanou stranku 0 (SQLite hlavicku a pocet potvrzenych stranek)
            // a ostrihneme pouze nepotvrzeny roztrzeny ocas bez zneplatneni potvrzenych stranek.
            std::array<uint8_t, kDbPageSizeBytes> page0{};
            const int p0_rc = readAndDecryptPage(f, 0, 0, page0.data());
            if (p0_rc != SQLITE_OK) {
                crypto::secureZero(page0.data(), page0.size());
                return p0_rc;
            }
            const bool valid_sqlite_hdr = (std::memcmp(page0.data(), "SQLite format 3\0", 16) == 0);
            const uint32_t hdr_pages    = valid_sqlite_hdr ? readBe32(page0.data() + 28) : 0u;
            crypto::secureZero(page0.data(), page0.size());
            if (!valid_sqlite_hdr || (hdr_pages > 0 && num_blocks < hdr_pages)) {
                return SQLITE_CORRUPT;
            }
            if (f->writable) {
                const sqlite3_int64 aligned = static_cast<sqlite3_int64>(num_blocks * kDbEncryptedPageBytes);
                const int tr_rc = inner->pMethods->xTruncate(inner, aligned);
                if (tr_rc != SQLITE_OK) return tr_rc;
            }
        }
        out_logical_size = num_blocks * kDbPageSizeBytes;
        return SQLITE_OK;
    }

    if (num_blocks == 0) {
        // Roztrzeny pocatecni zapis hlavicky prazdneho journal/WAL souboru pred xSync.
        if (f->writable) {
            const int tr_rc = inner->pMethods->xTruncate(inner, 0);
            if (tr_rc != SQLITE_OK) return tr_rc;
        }
        out_logical_size = 0;
        return SQLITE_OK;
    }

    std::array<uint8_t, kDbPageSizeBytes> hdr{};
    const int hdr_rc = readAndDecryptPage(f, kHeaderPageIndex, 0, hdr.data());
    if (hdr_rc != SQLITE_OK) {
        crypto::secureZero(hdr.data(), hdr.size());
        return hdr_rc;
    }
    const uint64_t logical_size = readBe64(hdr.data());
    crypto::secureZero(hdr.data(), hdr.size());

    const uint64_t needed_data_blocks = (logical_size + kDbPageSizeBytes - 1) / kDbPageSizeBytes;
    if (num_blocks < 1 + needed_data_blocks) {
        return SQLITE_CORRUPT;
    }
    if (tail_bytes != 0 && f->writable) {
        const sqlite3_int64 aligned = static_cast<sqlite3_int64>(num_blocks * kDbEncryptedPageBytes);
        const int tr_rc = inner->pMethods->xTruncate(inner, aligned);
        if (tr_rc != SQLITE_OK) return tr_rc;
    }
    out_logical_size = logical_size;
    return SQLITE_OK;
}

int sanitizeCrashTailOnOpen(AeadFile* f) {
    sqlite3_file* inner = innerFile(f);
    sqlite3_int64 phys_size = 0;
    const int fs_rc = inner->pMethods->xFileSize(inner, &phys_size);
    if (fs_rc != SQLITE_OK) return fs_rc;
    if (phys_size <= 0) return SQLITE_OK;

    uint64_t logical_size = 0;
    const int sz_rc = loadLogicalSize(f, logical_size);
    if (sz_rc != SQLITE_OK) return sz_rc;

    if (f->role == DbFileRole::MainDb) {
        const uint64_t num_blocks = logical_size / kDbPageSizeBytes;
        if (num_blocks >= 1) {
            std::array<uint8_t, kDbPageSizeBytes> page_buf{};
            const int p0_rc = readAndDecryptPage(f, 0, 0, page_buf.data());
            if (p0_rc != SQLITE_OK) {
                crypto::secureZero(page_buf.data(), page_buf.size());
                return p0_rc;
            }
            const bool valid_hdr     = (std::memcmp(page_buf.data(), "SQLite format 3\0", 16) == 0);
            const uint32_t hdr_pages = valid_hdr ? readBe32(page_buf.data() + 28) : 0u;
            if (valid_hdr && hdr_pages >= 1) {
                if (num_blocks < hdr_pages) {
                    crypto::secureZero(page_buf.data(), page_buf.size());
                    return SQLITE_CORRUPT;
                }
                if (f->writable && num_blocks > hdr_pages) {
                    for (uint64_t b = hdr_pages; b < num_blocks; ++b) {
                        if (readAndDecryptPage(f, b, physicalOffsetForDataPage(f->role, b), page_buf.data()) != SQLITE_OK) {
                            const sqlite3_int64 valid_phys = static_cast<sqlite3_int64>(b * kDbEncryptedPageBytes);
                            crypto::secureZero(page_buf.data(), page_buf.size());
                            return inner->pMethods->xTruncate(inner, valid_phys);
                        }
                    }
                }
            }
            crypto::secureZero(page_buf.data(), page_buf.size());
        }
    }
    return SQLITE_OK;
}

// --- sqlite3_io_methods --------------------------------------------------------------------------

int aeadClose(sqlite3_file* pFile) {
    auto* f = reinterpret_cast<AeadFile*>(pFile);
    sqlite3_file* inner = innerFile(f);
    int rc = SQLITE_OK;
    if (inner->pMethods != nullptr) {
        rc = inner->pMethods->xClose(inner);
        inner->pMethods = nullptr;
    }
    f->base.pMethods = nullptr;
    f->ctx = nullptr;
    return rc;
}

int aeadRead(sqlite3_file* pFile, void* zBuf, int iAmt, sqlite3_int64 iOfst) {
    if (iAmt < 0 || iOfst < 0 || (iAmt > 0 && zBuf == nullptr)) {
        return SQLITE_IOERR_READ;
    }
    if (iAmt == 0) return SQLITE_OK;

    auto* f = reinterpret_cast<AeadFile*>(pFile);
    uint64_t logical_size = 0;
    const int sz_rc = loadLogicalSize(f, logical_size);
    if (sz_rc != SQLITE_OK) return sz_rc;

    const uint64_t start = static_cast<uint64_t>(iOfst);
    const uint64_t req   = static_cast<uint64_t>(iAmt);
    auto* dst = static_cast<uint8_t*>(zBuf);

    if (start >= logical_size) {
        std::memset(dst, 0, static_cast<size_t>(req));
        return SQLITE_IOERR_SHORT_READ;
    }

    const uint64_t avail = std::min<uint64_t>(req, logical_size - start);
    std::array<uint8_t, kDbPageSizeBytes> page_buf{};

    uint64_t copied = 0;
    while (copied < avail) {
        const uint64_t cur_ofst    = start + copied;
        const uint64_t page_idx    = cur_ofst / kDbPageSizeBytes;
        const size_t   off_in_page = static_cast<size_t>(cur_ofst % kDbPageSizeBytes);
        const size_t   chunk       = static_cast<size_t>(std::min<uint64_t>(avail - copied, kDbPageSizeBytes - off_in_page));

        const sqlite3_int64 phys_offset = physicalOffsetForDataPage(f->role, page_idx);
        const int rc = readAndDecryptPage(f, page_idx, phys_offset, page_buf.data());
        if (rc != SQLITE_OK) {
            crypto::secureZero(page_buf.data(), page_buf.size());
            crypto::secureZero(dst, static_cast<size_t>(req));
            return rc;
        }

        std::memcpy(dst + copied, page_buf.data() + off_in_page, chunk);
        copied += chunk;
    }

    crypto::secureZero(page_buf.data(), page_buf.size());

    if (avail < req) {
        std::memset(dst + avail, 0, static_cast<size_t>(req - avail));
        return SQLITE_IOERR_SHORT_READ;
    }
    return SQLITE_OK;
}

int aeadWrite(sqlite3_file* pFile, const void* zBuf, int iAmt, sqlite3_int64 iOfst) {
    if (iAmt < 0 || iOfst < 0 || (iAmt > 0 && zBuf == nullptr)) {
        return SQLITE_IOERR_WRITE;
    }
    if (iAmt == 0) return SQLITE_OK;

    auto* f = reinterpret_cast<AeadFile*>(pFile);
    if (f->role != DbFileRole::MainDb) {
        sqlite3_file* inner = innerFile(f);
        sqlite3_int64 phys_size = 0;
        const int fs_rc = inner->pMethods->xFileSize(inner, &phys_size);
        if (fs_rc != SQLITE_OK) return fs_rc;
        if (phys_size < 0) return SQLITE_CORRUPT;
        if (phys_size == 0) {
            // Pred jakymkoli zapisem na offset > 0 (napr. SQLite -journal na offset 4124)
            // nejprve zapiseme platnou zasifrovanou hlavicku velikosti 0 na fyzicky offset 0,
            // aby pripadny SQLITE_FULL nebo pad pred xSync nikdy nezanechal nulovou hlavicku (SQLITE_CORRUPT).
            const int init_hdr_rc = writeLogicalSizeHeader(f, 0);
            if (init_hdr_rc != SQLITE_OK) return init_hdr_rc;
        }
    }

    uint64_t logical_size = 0;
    const int sz_rc = loadLogicalSize(f, logical_size);
    if (sz_rc != SQLITE_OK) return sz_rc;

    const uint64_t old_num_pages = (logical_size + kDbPageSizeBytes - 1) / kDbPageSizeBytes;
    const uint64_t start         = static_cast<uint64_t>(iOfst);
    const uint64_t len           = static_cast<uint64_t>(iAmt);
    const uint64_t end           = start + len;
    const uint64_t first_page    = start / kDbPageSizeBytes;

    // Pokud zapis preskakuje mezery za koncem souboru, vyplnime preskocene stranky
    // validnimi sifrovanymi nulovymi strankami (zadne neautentizovane diry).
    if (first_page > old_num_pages) {
        std::array<uint8_t, kDbPageSizeBytes> zero_page{};
        for (uint64_t p = old_num_pages; p < first_page; ++p) {
            const int rc = encryptAndWritePage(f, p, physicalOffsetForDataPage(f->role, p), zero_page.data());
            if (rc != SQLITE_OK) return rc;
        }
    }

    const auto* src = static_cast<const uint8_t*>(zBuf);
    std::array<uint8_t, kDbPageSizeBytes> page_buf{};

    uint64_t written = 0;
    while (written < len) {
        const uint64_t cur_ofst    = start + written;
        const uint64_t page_idx    = cur_ofst / kDbPageSizeBytes;
        const size_t   off_in_page = static_cast<size_t>(cur_ofst % kDbPageSizeBytes);
        const size_t   chunk       = static_cast<size_t>(std::min<uint64_t>(len - written, kDbPageSizeBytes - off_in_page));
        const sqlite3_int64 phys_offset = physicalOffsetForDataPage(f->role, page_idx);

        int rc = SQLITE_OK;
        if (off_in_page == 0 && chunk == kDbPageSizeBytes) {
            rc = encryptAndWritePage(f, page_idx, phys_offset, src + written);
        } else {
            if (page_idx < old_num_pages) {
                rc = readAndDecryptPage(f, page_idx, phys_offset, page_buf.data());
                if (rc != SQLITE_OK) {
                    crypto::secureZero(page_buf.data(), page_buf.size());
                    return rc;
                }
            } else {
                page_buf.fill(0);
            }
            std::memcpy(page_buf.data() + off_in_page, src + written, chunk);
            rc = encryptAndWritePage(f, page_idx, phys_offset, page_buf.data());
        }
        if (rc != SQLITE_OK) {
            crypto::secureZero(page_buf.data(), page_buf.size());
            return rc;
        }
        written += chunk;
    }

    crypto::secureZero(page_buf.data(), page_buf.size());

    if (f->role != DbFileRole::MainDb && (end > logical_size || logical_size == 0)) {
        const uint64_t new_logical_size = std::max<uint64_t>(logical_size, end);
        const int hdr_rc = writeLogicalSizeHeader(f, new_logical_size);
        if (hdr_rc != SQLITE_OK) return hdr_rc;
    }
    return SQLITE_OK;
}

int aeadTruncate(sqlite3_file* pFile, sqlite3_int64 size) {
    if (size < 0) return SQLITE_IOERR_TRUNCATE;
    auto* f = reinterpret_cast<AeadFile*>(pFile);
    sqlite3_file* inner = innerFile(f);

    if (size == 0) {
        return inner->pMethods->xTruncate(inner, 0);
    }

    const uint64_t u_size = static_cast<uint64_t>(size);
    if (f->role == DbFileRole::MainDb) {
        if ((u_size % kDbPageSizeBytes) != 0) {
            return SQLITE_IOERR_TRUNCATE;
        }
        const sqlite3_int64 phys_size = static_cast<sqlite3_int64>((u_size / kDbPageSizeBytes) * kDbEncryptedPageBytes);
        return inner->pMethods->xTruncate(inner, phys_size);
    }

    const uint64_t num_pages = (u_size + kDbPageSizeBytes - 1) / kDbPageSizeBytes;
    const size_t   tail      = static_cast<size_t>(u_size % kDbPageSizeBytes);
    if (tail != 0) {
        const uint64_t last_page = num_pages - 1;
        const sqlite3_int64 phys_offset = physicalOffsetForDataPage(f->role, last_page);
        std::array<uint8_t, kDbPageSizeBytes> page_buf{};
        int rc = readAndDecryptPage(f, last_page, phys_offset, page_buf.data());
        if (rc != SQLITE_OK) {
            crypto::secureZero(page_buf.data(), page_buf.size());
            return rc;
        }
        std::memset(page_buf.data() + tail, 0, kDbPageSizeBytes - tail);
        rc = encryptAndWritePage(f, last_page, phys_offset, page_buf.data());
        crypto::secureZero(page_buf.data(), page_buf.size());
        if (rc != SQLITE_OK) return rc;
    }

    const sqlite3_int64 phys_size = static_cast<sqlite3_int64>((1 + num_pages) * kDbEncryptedPageBytes);
    const int tr_rc = inner->pMethods->xTruncate(inner, phys_size);
    if (tr_rc != SQLITE_OK) return tr_rc;

    return writeLogicalSizeHeader(f, u_size);
}

int aeadSync(sqlite3_file* pFile, int flags) {
    sqlite3_file* inner = innerFile(reinterpret_cast<AeadFile*>(pFile));
    return inner->pMethods->xSync(inner, flags);
}

int aeadFileSize(sqlite3_file* pFile, sqlite3_int64* pSize) {
    if (pSize == nullptr) return SQLITE_IOERR_FSTAT;
    auto* f = reinterpret_cast<AeadFile*>(pFile);
    uint64_t logical_size = 0;
    const int rc = loadLogicalSize(f, logical_size);
    if (rc != SQLITE_OK) return rc;
    *pSize = static_cast<sqlite3_int64>(logical_size);
    return SQLITE_OK;
}

int aeadLock(sqlite3_file* pFile, int lock_level) {
    sqlite3_file* inner = innerFile(reinterpret_cast<AeadFile*>(pFile));
    return inner->pMethods->xLock(inner, lock_level);
}

int aeadUnlock(sqlite3_file* pFile, int lock_level) {
    sqlite3_file* inner = innerFile(reinterpret_cast<AeadFile*>(pFile));
    return inner->pMethods->xUnlock(inner, lock_level);
}

int aeadCheckReservedLock(sqlite3_file* pFile, int* pResOut) {
    sqlite3_file* inner = innerFile(reinterpret_cast<AeadFile*>(pFile));
    return inner->pMethods->xCheckReservedLock(inner, pResOut);
}

int aeadFileControl(sqlite3_file* pFile, int op, void* pArg) {
    auto* f = reinterpret_cast<AeadFile*>(pFile);
    sqlite3_file* inner = innerFile(f);
    switch (op) {
        case SQLITE_FCNTL_MMAP_SIZE:
            // Zakazat mmap nad sifrovanym souborem (SQLite by cetlo ciphertext primo).
            if (pArg != nullptr) {
                *static_cast<sqlite3_int64*>(pArg) = 0;
            }
            return SQLITE_OK;
        case SQLITE_FCNTL_SIZE_HINT:
            // Nepreposilat logickou velikost na OS VFS (rozbilo by zarovnani na 4124 B).
            return SQLITE_OK;
        case SQLITE_FCNTL_HAS_MOVED:
            return inner->pMethods->xFileControl(inner, op, pArg);
        default:
            return SQLITE_NOTFOUND;
    }
}

int aeadSectorSize(sqlite3_file* /*pFile*/) {
    return static_cast<int>(kDbPageSizeBytes);
}

int aeadDeviceCharacteristics(sqlite3_file* /*pFile*/) {
    return 0;
}

const sqlite3_io_methods kAeadIoMethods = {
    1,                          // iVersion = 1 (bez SHM; bezpecne s journal_mode=DELETE/PERSIST nebo EXCLUSIVE WAL)
    aeadClose,
    aeadRead,
    aeadWrite,
    aeadTruncate,
    aeadSync,
    aeadFileSize,
    aeadLock,
    aeadUnlock,
    aeadCheckReservedLock,
    aeadFileControl,
    aeadSectorSize,
    aeadDeviceCharacteristics,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
};

// --- sqlite3_vfs metody --------------------------------------------------------------------------

int aeadVfsOpen(sqlite3_vfs* pVfs, const char* zName, sqlite3_file* pFile, int flags, int* pOutFlags) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    auto* f   = reinterpret_cast<AeadFile*>(pFile);
    std::memset(f, 0, alignedAeadFileSize() + static_cast<size_t>(ctx->base_vfs->szOsFile));

    sqlite3_file* inner = innerFile(f);
    const int rc = ctx->base_vfs->xOpen(ctx->base_vfs, zName, inner, flags, pOutFlags);
    if (rc != SQLITE_OK) {
        f->base.pMethods = nullptr;
        return rc;
    }

#if !defined(_WIN32)
    if (zName != nullptr && (flags & SQLITE_OPEN_CREATE) != 0) {
        (void)::chmod(zName, 0600);
    }
#endif

    f->base.pMethods = &kAeadIoMethods;
    f->ctx           = ctx;
    f->role          = roleFromOpenFlags(flags);
    f->writable      = (flags & SQLITE_OPEN_READWRITE) != 0;

    const int san_rc = sanitizeCrashTailOnOpen(f);
    if (san_rc != SQLITE_OK) {
        (void)aeadClose(&f->base);
        return san_rc;
    }
    return SQLITE_OK;
}

int aeadVfsDelete(sqlite3_vfs* pVfs, const char* zName, int syncDir) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xDelete(ctx->base_vfs, zName, syncDir);
}

int aeadVfsAccess(sqlite3_vfs* pVfs, const char* zName, int flags, int* pResOut) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xAccess(ctx->base_vfs, zName, flags, pResOut);
}

int aeadVfsFullPathname(sqlite3_vfs* pVfs, const char* zName, int nOut, char* zOut) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xFullPathname(ctx->base_vfs, zName, nOut, zOut);
}

int aeadVfsRandomness(sqlite3_vfs* pVfs, int nByte, char* zOut) {
    if (nByte > 0 && zOut != nullptr) {
        if (crypto::randomBytes(std::span<uint8_t>(reinterpret_cast<uint8_t*>(zOut), static_cast<size_t>(nByte))).ok()) {
            return nByte;
        }
    }
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xRandomness(ctx->base_vfs, nByte, zOut);
}

int aeadVfsSleep(sqlite3_vfs* pVfs, int microseconds) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xSleep(ctx->base_vfs, microseconds);
}

int aeadVfsCurrentTime(sqlite3_vfs* pVfs, double* prNow) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xCurrentTime(ctx->base_vfs, prNow);
}

int aeadVfsGetLastError(sqlite3_vfs* pVfs, int nBuf, char* zBuf) {
    auto* ctx = static_cast<VfsContext*>(pVfs->pAppData);
    return ctx->base_vfs->xGetLastError(ctx->base_vfs, nBuf, zBuf);
}

}  // namespace

struct AeadVfs::Impl {
    VfsContext ctx;

    ~Impl() {
        if (ctx.registered) {
            (void)sqlite3_vfs_unregister(&ctx.vfs);
            ctx.registered = false;
        }
        // ctx.master_key (~SecretBytes) bezpecne vynuluje klic pri destrukci.
    }
};

AeadVfs::AeadVfs(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}

AeadVfs::~AeadVfs() = default;

Result<std::unique_ptr<AeadVfs>> AeadVfs::create(crypto::SecretBytes master_key) {
    if (master_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "AeadVfs: master_key must be 32 bytes");
    }

    constexpr std::string_view kDbPageDomain = "apchat-v2-db-page/1";
    const crypto::ByteView domain_info(reinterpret_cast<const uint8_t*>(kDbPageDomain.data()), kDbPageDomain.size());
    auto derived_key = crypto::hkdfSha256(crypto::ByteView{}, master_key.view(), domain_info, crypto::kAeadKeySize);
    crypto::secureZero(master_key.data(), master_key.size());
    master_key = crypto::SecretBytes{};
    if (!derived_key.ok()) {
        return derived_key.error();
    }

    sqlite3_vfs* base = sqlite3_vfs_find(nullptr);
    if (base == nullptr) {
        return makeError(ErrorCode::Internal, "AeadVfs: default SQLite VFS not found");
    }

    auto impl = std::make_unique<Impl>();
    impl->ctx.base_vfs   = base;
    impl->ctx.master_key = std::move(derived_key.value());
    impl->ctx.name       = "apchat_aead_v2_" + std::to_string(g_vfs_counter.fetch_add(1, std::memory_order_relaxed));

    sqlite3_vfs& v   = impl->ctx.vfs;
    v.iVersion       = 1;
    v.szOsFile       = static_cast<int>(alignedAeadFileSize()) + base->szOsFile;
    v.mxPathname     = base->mxPathname;
    v.pNext          = nullptr;
    v.zName          = impl->ctx.name.c_str();
    v.pAppData       = &impl->ctx;
    v.xOpen          = aeadVfsOpen;
    v.xDelete        = aeadVfsDelete;
    v.xAccess        = aeadVfsAccess;
    v.xFullPathname  = aeadVfsFullPathname;
    v.xDlOpen        = nullptr;   // Zakaz dynamickeho nacitani rozsireni SQLite (defense-in-depth).
    v.xDlError       = nullptr;
    v.xDlSym         = nullptr;
    v.xDlClose       = nullptr;
    v.xRandomness    = aeadVfsRandomness;
    v.xSleep         = aeadVfsSleep;
    v.xCurrentTime   = aeadVfsCurrentTime;
    v.xGetLastError  = aeadVfsGetLastError;

    const int rc = sqlite3_vfs_register(&v, 0);
    if (rc != SQLITE_OK) {
        return makeError(ErrorCode::Internal, "AeadVfs: sqlite3_vfs_register failed");
    }
    impl->ctx.registered = true;

    return std::unique_ptr<AeadVfs>(new AeadVfs(std::move(impl)));
}

const char* AeadVfs::vfsName() const noexcept {
    return impl_ ? impl_->ctx.name.c_str() : "";
}

}  // namespace apchat::v2
