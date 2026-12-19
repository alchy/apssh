// @component apchat_store_v2
// @purpose   SQLite 3 VFS sifrujici kazdou 4 KiB stranku pomoci AES-256-GCM nad ithaca::crypto (zero-plaintext na disku).
// @depends   core, crypto
// @thread    worker
//
// Fyzicky zaznam stranky na disku:
//   [12 B nahodny nonce][4096 B ciphertext][16 B GCM tag] = 4124 B
//   - Hlavni DB soubor (file_role = 0x01): primy O(1) offset `page_idx * 4124`.
//   - Journal/WAL/docasne soubory (file_role = 0x02..0x04): na offsetu 0 sifrovana 4124 B hlavicka
//     s presnou logickou delkou (page_idx = UINT64_MAX), datove bloky na `(1 + page_idx) * 4124`.
//   - AAD = "apchat-db-page/2" || 0x00 || file_role (1 B) || u64_be(page_idx).
//   - Pri manipulaci 1 bajtu na disku vraci SQLITE_CORRUPT.
//   - Master klic (32 B SecretBytes) se pri zaniku VFS bezpecne vynuluje.
#pragma once

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

namespace apchat::v2 {

using namespace ::ithaca;

inline constexpr size_t kDbPageSizeBytes         = 4096;
inline constexpr size_t kDbPageNonceBytes        = 12;
inline constexpr size_t kDbPageTagBytes          = 16;
inline constexpr size_t kDbEncryptedPageBytes    = kDbPageNonceBytes + kDbPageSizeBytes + kDbPageTagBytes;  // 4124 B

enum class DbFileRole : uint8_t {
    MainDb      = 0x01,
    MainJournal = 0x02,
    Wal         = 0x03,
    Other       = 0x04,
};

// RAII wrapper nad registrovanym sqlite3_vfs. Kazda instance ma unikatni jmeno VFS
// a vlastni 32 B master_key (vynulovany pri destrukci po odregistraci VFS).
class AeadVfs {
public:
    static Result<std::unique_ptr<AeadVfs>> create(crypto::SecretBytes master_key);
    ~AeadVfs();

    AeadVfs(const AeadVfs&) = delete;
    AeadVfs& operator=(const AeadVfs&) = delete;

    // Jmeno VFS pro sqlite3_open_v2(..., vfsName()).
    const char* vfsName() const noexcept;

private:
    struct Impl;
    explicit AeadVfs(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat::v2
