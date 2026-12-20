// @component apchat_service_v2
// @purpose   Implementace migrace Zarizeni A -> Zarizeni B (.apbackup Argon2id + streamovane 64 KiB AEAD chunky + staging import s plnou kontinuitou identity).
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    worker
#include <apchat/v2/migration.h>

#include <apchat/v2/frames.h>
#include <apchat/v2/fs_utf8_v2.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>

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
constexpr uint8_t kKdfIdArgon2idHkdf          = 0x01;
constexpr uint8_t kKdfIdPbkdf2Hkdf            = 0x02;
constexpr uint8_t kAeadIdAes256Gcm            = 0x01;
constexpr uint8_t kFlagIncludeBlobs           = 0x01;
constexpr size_t  kChunkWireOverhead          = 8 + 1 + 4 + crypto::kAeadTagSize + crypto::kSha256Size;  // 61 B
constexpr uint64_t kMaxAccountCborBytes       = 1024ull * 1024ull;  // 1 MiB

struct DecryptedMigrationChunk {
    crypto::SecretBytes plaintext;
    bool                is_final = false;
};

std::FILE* fopenUtf8(const std::string& utf8_path, const char* mode) noexcept {
    const fs::path p = v2Utf8Path(utf8_path);
#if defined(_WIN32)
    std::wstring wmode;
    for (const char* m = mode; m != nullptr && *m != '\0'; ++m) {
        wmode.push_back(static_cast<wchar_t>(static_cast<unsigned char>(*m)));
    }
    return _wfopen(p.c_str(), wmode.c_str());
#else
    return std::fopen(p.c_str(), mode);
#endif
}

struct FileGuard {
    std::FILE* fp = nullptr;
    ~FileGuard() {
        if (fp != nullptr) std::fclose(fp);
    }
    explicit FileGuard(std::FILE* f) noexcept : fp(f) {}
    FileGuard(const FileGuard&) = delete;
    FileGuard& operator=(const FileGuard&) = delete;
};

struct StagingDirGuard {
    std::string dir_path;
    ~StagingDirGuard() {
        if (!dir_path.empty()) {
            ChatStoreV2::cryptoShredPath(dir_path);
        }
    }
    explicit StagingDirGuard(std::string p) noexcept : dir_path(std::move(p)) {}
    StagingDirGuard(const StagingDirGuard&) = delete;
    StagingDirGuard& operator=(const StagingDirGuard&) = delete;
};

uint64_t rotr64(uint64_t x, unsigned n) noexcept {
    return (x >> n) | (x << (64u - n));
}

void storeLe32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void storeLe64(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0; i < 8; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
}

uint64_t loadLe64(const uint8_t* src) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v |= static_cast<uint64_t>(src[i]) << (i * 8);
    return v;
}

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

std::string randomHexSuffix() {
    static constexpr char kHex[] = "0123456789abcdef";
    std::array<uint8_t, 8> rnd{};
    (void)crypto::randomBytes(rnd);
    std::string out;
    out.reserve(16);
    for (uint8_t b : rnd) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

// =================================================================================================
// RFC 7693 BLAKE2b + RFC 9106 Argon2id (cisty C++20 bez mbedtls, secureZero vsech bloku v RAM)
// =================================================================================================

constexpr uint64_t kBlake2bIv[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
};

constexpr uint8_t kBlake2bSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

class Blake2bState {
public:
    explicit Blake2bState(size_t out_len) noexcept : out_len_(out_len) {
        std::memcpy(h_.data(), kBlake2bIv, sizeof(kBlake2bIv));
        h_[0] ^= 0x01010000ull ^ static_cast<uint64_t>(out_len_);
    }

    ~Blake2bState() {
        crypto::secureZero(h_.data(), sizeof(h_));
        crypto::secureZero(buf_.data(), sizeof(buf_));
    }

    void update(ByteView data) noexcept {
        size_t offset = 0;
        while (offset < data.size()) {
            if (buf_len_ == 128) {
                t0_ += 128;
                if (t0_ < 128) ++t1_;
                compress(false);
                buf_len_ = 0;
            }
            const size_t take = std::min(128 - buf_len_, data.size() - offset);
            std::memcpy(buf_.data() + buf_len_, data.data() + offset, take);
            buf_len_ += take;
            offset += take;
        }
    }

    void updateLe32(uint32_t v) noexcept {
        uint8_t b[4];
        storeLe32(b, v);
        update(b);
    }

    void finalize(std::span<uint8_t> out) noexcept {
        t0_ += static_cast<uint64_t>(buf_len_);
        if (t0_ < buf_len_) ++t1_;
        if (buf_len_ < 128) {
            std::memset(buf_.data() + buf_len_, 0, 128 - buf_len_);
        }
        compress(true);

        uint8_t digest[64];
        for (size_t i = 0; i < 8; ++i) storeLe64(digest + i * 8, h_[i]);
        std::memcpy(out.data(), digest, out_len_);
        crypto::secureZero(digest, sizeof(digest));
    }

private:
    static void gMix(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d, uint64_t x, uint64_t y) noexcept {
        a = a + b + x;
        d = rotr64(d ^ a, 32);
        c = c + d;
        b = rotr64(b ^ c, 24);
        a = a + b + y;
        d = rotr64(d ^ a, 16);
        c = c + d;
        b = rotr64(b ^ c, 63);
    }

    void compress(bool is_last) noexcept {
        uint64_t m[16];
        for (size_t i = 0; i < 16; ++i) m[i] = loadLe64(buf_.data() + i * 8);

        uint64_t v[16];
        for (size_t i = 0; i < 8; ++i) v[i] = h_[i];
        for (size_t i = 8; i < 16; ++i) v[i] = kBlake2bIv[i - 8];
        v[12] ^= t0_;
        v[13] ^= t1_;
        if (is_last) v[14] = ~v[14];

        for (size_t r = 0; r < 12; ++r) {
            const uint8_t* s = kBlake2bSigma[r];
            gMix(v[0], v[4], v[8],  v[12], m[s[0]],  m[s[1]]);
            gMix(v[1], v[5], v[9],  v[13], m[s[2]],  m[s[3]]);
            gMix(v[2], v[6], v[10], v[14], m[s[4]],  m[s[5]]);
            gMix(v[3], v[7], v[11], v[15], m[s[6]],  m[s[7]]);
            gMix(v[0], v[5], v[10], v[15], m[s[8]],  m[s[9]]);
            gMix(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
            gMix(v[2], v[7], v[8],  v[13], m[s[12]], m[s[13]]);
            gMix(v[3], v[4], v[9],  v[14], m[s[14]], m[s[15]]);
        }

        for (size_t i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
        crypto::secureZero(m, sizeof(m));
        crypto::secureZero(v, sizeof(v));
    }

    std::array<uint64_t, 8>  h_{};
    std::array<uint8_t, 128> buf_{};
    size_t                   buf_len_ = 0;
    size_t                   out_len_ = 64;
    uint64_t                 t0_      = 0;
    uint64_t                 t1_      = 0;
};

using Argon2Block = std::array<uint64_t, 128>;  // 1024 B

void blake2bLong(ByteView input, std::span<uint8_t> out) noexcept {
    const uint32_t tau = static_cast<uint32_t>(out.size());
    if (tau <= 64) {
        Blake2bState st(tau);
        st.updateLe32(tau);
        st.update(input);
        st.finalize(out);
        return;
    }

    uint8_t v_buf[64];
    {
        Blake2bState st(64);
        st.updateLe32(tau);
        st.update(input);
        st.finalize(v_buf);
    }
    std::memcpy(out.data(), v_buf, 32);

    size_t written   = 32;
    size_t remaining = out.size() - 32;
    while (remaining > 64) {
        Blake2bState st(64);
        st.update(v_buf);
        st.finalize(v_buf);
        std::memcpy(out.data() + written, v_buf, 32);
        written += 32;
        remaining -= 32;
    }

    Blake2bState st(remaining);
    st.update(v_buf);
    st.finalize(out.subspan(written, remaining));
    crypto::secureZero(v_buf, sizeof(v_buf));
}

inline uint64_t fBlaMka(uint64_t x, uint64_t y) noexcept {
    const uint64_t lo_x = x & 0xFFFFFFFFull;
    const uint64_t lo_y = y & 0xFFFFFFFFull;
    return x + y + 2ull * lo_x * lo_y;
}

inline void gbMix(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d) noexcept {
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 32);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 24);
    a = fBlaMka(a, b);
    d = rotr64(d ^ a, 16);
    c = fBlaMka(c, d);
    b = rotr64(b ^ c, 63);
}

void blake2bPermute(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3,
                    uint64_t& v4, uint64_t& v5, uint64_t& v6, uint64_t& v7,
                    uint64_t& v8, uint64_t& v9, uint64_t& v10, uint64_t& v11,
                    uint64_t& v12, uint64_t& v13, uint64_t& v14, uint64_t& v15) noexcept {
    gbMix(v0, v4, v8,  v12);
    gbMix(v1, v5, v9,  v13);
    gbMix(v2, v6, v10, v14);
    gbMix(v3, v7, v11, v15);
    gbMix(v0, v5, v10, v15);
    gbMix(v1, v6, v11, v12);
    gbMix(v2, v7, v8,  v13);
    gbMix(v3, v4, v9,  v14);
}

void argon2Compress(const Argon2Block& x, const Argon2Block& y, Argon2Block& out, bool xor_with_out) noexcept {
    Argon2Block r{};
    for (size_t i = 0; i < 128; ++i) r[i] = x[i] ^ y[i];
    Argon2Block z = r;

    for (size_t row = 0; row < 8; ++row) {
        const size_t b = row * 16;
        blake2bPermute(z[b + 0], z[b + 1], z[b + 2],  z[b + 3],  z[b + 4],  z[b + 5],  z[b + 6],  z[b + 7],
                       z[b + 8], z[b + 9], z[b + 10], z[b + 11], z[b + 12], z[b + 13], z[b + 14], z[b + 15]);
    }
    for (size_t col = 0; col < 8; ++col) {
        const size_t c = col * 2;
        blake2bPermute(z[c + 0],  z[c + 1],  z[c + 16], z[c + 17], z[c + 32], z[c + 33], z[c + 48], z[c + 49],
                       z[c + 64], z[c + 65], z[c + 80], z[c + 81], z[c + 96], z[c + 97], z[c + 112], z[c + 113]);
    }

    if (xor_with_out) {
        for (size_t i = 0; i < 128; ++i) out[i] ^= z[i] ^ r[i];
    } else {
        for (size_t i = 0; i < 128; ++i) out[i] = z[i] ^ r[i];
    }
    crypto::secureZero(r.data(), sizeof(r));
    crypto::secureZero(z.data(), sizeof(z));
}

void nextAddressBlock(Argon2Block& input_block, Argon2Block& address_block) noexcept {
    const Argon2Block zero{};
    Argon2Block tmp{};
    ++input_block[6];
    argon2Compress(zero, input_block, tmp, false);
    argon2Compress(zero, tmp, address_block, false);
    crypto::secureZero(tmp.data(), sizeof(tmp));
}

Result<crypto::SecretBytes> computeArgon2idRaw(ByteView password, ByteView salt,
                                               uint32_t mem_kib, uint32_t iterations,
                                               uint32_t parallelism, size_t out_len,
                                               ByteView secret = {}, ByteView associated_data = {}) {
    if (mem_kib > kMaxArgon2idMemKib ||
        iterations < kMinArgon2idIterations || iterations > kMaxArgon2idIterations ||
        parallelism < kMinArgon2idParallelism || parallelism > kMaxArgon2idParallelism ||
        mem_kib < 8u * parallelism || salt.size() < 8 || out_len < 4 || out_len > 1024) {
        return makeError(ErrorCode::InvalidArgument, "migration: Argon2id parameters out of bounds");
    }

    const uint32_t p              = parallelism;
    const uint32_t m_prime        = 4u * p * (mem_kib / (4u * p));
    const uint32_t q              = m_prime / p;
    const uint32_t segment_length = q / 4u;
    constexpr uint32_t kVersion   = 0x13u;
    constexpr uint32_t kTypeId    = 2u;  // Argon2id

    std::array<uint8_t, 64> h0{};
    {
        Blake2bState st(64);
        st.updateLe32(p);
        st.updateLe32(static_cast<uint32_t>(out_len));
        st.updateLe32(mem_kib);
        st.updateLe32(iterations);
        st.updateLe32(kVersion);
        st.updateLe32(kTypeId);
        st.updateLe32(static_cast<uint32_t>(password.size()));
        st.update(password);
        st.updateLe32(static_cast<uint32_t>(salt.size()));
        st.update(salt);
        st.updateLe32(static_cast<uint32_t>(secret.size()));
        if (!secret.empty()) st.update(secret);
        st.updateLe32(static_cast<uint32_t>(associated_data.size()));
        if (!associated_data.empty()) st.update(associated_data);
        st.finalize(h0);
    }

    std::vector<Argon2Block> memory(m_prime);
    auto blockAt = [&](uint32_t lane, uint32_t col) -> Argon2Block& {
        return memory[static_cast<size_t>(lane) * q + col];
    };

    std::array<uint8_t, 72>   init_in{};
    std::array<uint8_t, 1024> init_out{};
    std::memcpy(init_in.data(), h0.data(), 64);
    for (uint32_t lane = 0; lane < p; ++lane) {
        for (uint32_t col = 0; col < 2; ++col) {
            storeLe32(init_in.data() + 64, col);
            storeLe32(init_in.data() + 68, lane);
            blake2bLong(init_in, init_out);
            Argon2Block& blk = blockAt(lane, col);
            for (size_t w = 0; w < 128; ++w) blk[w] = loadLe64(init_out.data() + w * 8);
        }
    }
    crypto::secureZero(init_in.data(), init_in.size());
    crypto::secureZero(init_out.data(), init_out.size());
    crypto::secureZero(h0.data(), h0.size());

    Argon2Block input_block{};
    Argon2Block address_block{};
    for (uint32_t pass = 0; pass < iterations; ++pass) {
        for (uint32_t slice = 0; slice < 4u; ++slice) {
            const bool data_independent = (pass == 0 && slice < 2u);
            for (uint32_t lane = 0; lane < p; ++lane) {
                if (data_independent) {
                    input_block.fill(0);
                    input_block[0] = pass;
                    input_block[1] = lane;
                    input_block[2] = slice;
                    input_block[3] = m_prime;
                    input_block[4] = iterations;
                    input_block[5] = kTypeId;
                    input_block[6] = 0;
                    if (pass == 0 && slice == 0) {
                        nextAddressBlock(input_block, address_block);
                    }
                }

                const uint32_t start_idx = (pass == 0 && slice == 0) ? 2u : 0u;
                for (uint32_t idx = start_idx; idx < segment_length; ++idx) {
                    const uint32_t cur_col  = slice * segment_length + idx;
                    const uint32_t prev_col = (cur_col == 0) ? (q - 1u) : (cur_col - 1u);

                    uint32_t j1 = 0;
                    uint32_t j2 = 0;
                    if (data_independent) {
                        const uint32_t addr_idx = idx % 128u;
                        if (addr_idx == 0) {
                            nextAddressBlock(input_block, address_block);
                        }
                        const uint64_t rval = address_block[addr_idx];
                        j1 = static_cast<uint32_t>(rval & 0xFFFFFFFFull);
                        j2 = static_cast<uint32_t>(rval >> 32);
                    } else {
                        const uint64_t rval = blockAt(lane, prev_col)[0];
                        j1 = static_cast<uint32_t>(rval & 0xFFFFFFFFull);
                        j2 = static_cast<uint32_t>(rval >> 32);
                    }

                    const uint32_t ref_lane = (pass == 0 && slice == 0) ? lane : (j2 % p);
                    uint32_t ref_area = 0;
                    if (pass == 0) {
                        if (slice == 0) {
                            ref_area = idx - 1u;
                        } else if (ref_lane == lane) {
                            ref_area = slice * segment_length + idx - 1u;
                        } else {
                            ref_area = slice * segment_length - (idx == 0 ? 1u : 0u);
                        }
                    } else {
                        if (ref_lane == lane) {
                            ref_area = q - segment_length + idx - 1u;
                        } else {
                            ref_area = q - segment_length - (idx == 0 ? 1u : 0u);
                        }
                    }

                    const uint64_t rel_x = (static_cast<uint64_t>(j1) * static_cast<uint64_t>(j1)) >> 32;
                    const uint64_t rel_y = (static_cast<uint64_t>(ref_area) * rel_x) >> 32;
                    const uint32_t rel_z = static_cast<uint32_t>(ref_area - 1u - rel_y);

                    const uint32_t start_pos = (pass == 0 || slice == 3u) ? 0u : ((slice + 1u) * segment_length);
                    const uint32_t ref_col   = (start_pos + rel_z) % q;

                    argon2Compress(blockAt(lane, prev_col), blockAt(ref_lane, ref_col),
                                   blockAt(lane, cur_col), pass > 0);
                }
            }
        }
    }
    crypto::secureZero(input_block.data(), sizeof(input_block));
    crypto::secureZero(address_block.data(), sizeof(address_block));

    Argon2Block final_blk = blockAt(0, q - 1u);
    for (uint32_t lane = 1; lane < p; ++lane) {
        const Argon2Block& b = blockAt(lane, q - 1u);
        for (size_t w = 0; w < 128; ++w) final_blk[w] ^= b[w];
    }

    std::array<uint8_t, 1024> final_bytes{};
    for (size_t w = 0; w < 128; ++w) storeLe64(final_bytes.data() + w * 8, final_blk[w]);

    crypto::SecretBytes result(out_len);
    blake2bLong(final_bytes, result.mutableView());

    crypto::secureZero(final_blk.data(), sizeof(final_blk));
    crypto::secureZero(final_bytes.data(), final_bytes.size());
    crypto::secureZero(memory.data(), memory.size() * sizeof(Argon2Block));
    return result;
}

Result<crypto::SecretBytes> computeArgon2id(ByteView password, ByteView salt,
                                            uint32_t mem_kib, uint32_t iterations,
                                            uint32_t parallelism, size_t out_len) {
    if (mem_kib < kMinArgon2idMemKib || mem_kib > kMaxArgon2idMemKib) {
        return makeError(ErrorCode::InvalidArgument, "migration: Argon2id mem_kib out of bounds");
    }
    return computeArgon2idRaw(password, salt, mem_kib, iterations, parallelism, out_len);
}

// =================================================================================================
// KDF a chunked AEAD pomocne funkce pro .apbackup
// =================================================================================================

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

Status validateKdfBounds(uint8_t kdf_id, uint32_t mem_kib, uint32_t iterations, uint32_t parallelism) noexcept {
    if (kdf_id == kKdfIdArgon2idHkdf) {
        if (mem_kib < kMinArgon2idMemKib || mem_kib > kMaxArgon2idMemKib ||
            iterations < kMinArgon2idIterations || iterations > kMaxArgon2idIterations ||
            parallelism < kMinArgon2idParallelism || parallelism > kMaxArgon2idParallelism) {
            return makeError(ErrorCode::InvalidArgument, "migration: Argon2id KDF parameters out of bounds");
        }
        return okStatus();
    }
    if (kdf_id == kKdfIdPbkdf2Hkdf) {
        if (iterations < kMinLegacyPbkdf2Iterations || iterations > kMaxLegacyPbkdf2Iterations) {
            return makeError(ErrorCode::InvalidArgument, "migration: PBKDF2 KDF iterations out of bounds");
        }
        return okStatus();
    }
    return makeError(ErrorCode::Unsupported, "migration: unsupported .apbackup KDF identifier");
}

Result<crypto::SecretBytes> deriveBackupKey(std::string_view passphrase, uint8_t kdf_id,
                                            ByteView salt, uint32_t mem_kib, uint32_t iterations,
                                            uint32_t parallelism, ByteView header_bytes) {
    if (passphrase.size() < kMinBackupPassphraseBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: passphrase must be at least 12 characters");
    }
    if (salt.size() != 16) {
        return makeError(ErrorCode::InvalidArgument, "migration: invalid KDF salt size");
    }
    if (const Status bounds_st = validateKdfBounds(kdf_id, mem_kib, iterations, parallelism); !bounds_st.ok()) {
        return bounds_st;
    }

    const ByteView pw(reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size());
    crypto::SecretBytes ikm;

    if (kdf_id == kKdfIdArgon2idHkdf) {
        auto arg_res = computeArgon2id(pw, salt, mem_kib, iterations, parallelism, 32);
        if (!arg_res.ok()) return arg_res.error();
        ikm = std::move(arg_res.value());
    } else {
        std::array<uint8_t, 20> salt_blk{};
        std::memcpy(salt_blk.data(), salt.data(), 16);
        salt_blk[19] = 1u;

        auto u_res = crypto::hmacSha256(pw, salt_blk);
        crypto::secureZero(salt_blk.data(), salt_blk.size());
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
        ikm = crypto::SecretBytes(t);
        crypto::secureZero(t.data(), t.size());
    }

    constexpr std::string_view kInfoPrefix = "apchat-apbackup-key/1";
    std::vector<uint8_t> info;
    info.reserve(kInfoPrefix.size() + header_bytes.size());
    info.insert(info.end(), kInfoPrefix.begin(), kInfoPrefix.end());
    info.insert(info.end(), header_bytes.begin(), header_bytes.end());

    auto final_key = crypto::hkdfSha256(salt, ikm.view(), info, crypto::kAeadKeySize);
    crypto::secureZero(ikm.data(), ikm.size());
    return final_key;
}

// Kanonicka CBOR sekvence klice "user_private_key" (0x70 = text(16)) + hlavicky 32 B bajtu (0x58, 0x20).
constexpr uint8_t kPrivKeyCborHeader[19] = {
    0x70, 'u', 's', 'e', 'r', '_', 'p', 'r', 'i', 'v', 'a', 't', 'e', '_', 'k', 'e', 'y', 0x58, 0x20
};

Result<crypto::SecretBytes> encodeAccountDataCbor(const MigrationAccountData& account) {
    if (!account.user_private_key.empty() && account.user_private_key.size() != 32) {
        return makeError(ErrorCode::InvalidArgument, "migration: user_private_key must be empty or 32 bytes");
    }
    if (!account.user_public_key.empty() && account.user_public_key.size() != 65) {
        return makeError(ErrorCode::InvalidArgument, "migration: user_public_key must be empty or 65 bytes");
    }

    codec::CborValue m = codec::CborValue::map();
    m.set("version", codec::CborValue::unsignedInteger(1));
    m.set("user_id", codec::CborValue::text(account.user_id));
    m.set("user_fp", codec::CborValue::bytes(account.user_fp));
    m.set("user_public_key", codec::CborValue::bytes(account.user_public_key));
    if (account.user_private_key.size() == 32) {
        // Vlozime 32 nulovych bajtu, aby CborValue::bytes_ (std::vector) nikdy nedrzelo tajny skalar!
        const std::array<uint8_t, 32> zero_placeholder{};
        m.set("user_private_key", codec::CborValue::bytes(zero_placeholder));
    } else {
        m.set("user_private_key", codec::CborValue::bytes(ByteView{}));
    }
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

    std::vector<uint8_t> raw = codec::encodeCbor(m);
    crypto::SecretBytes out(raw);
    if (!raw.empty()) crypto::secureZero(raw.data(), raw.size());

    if (account.user_private_key.size() == 32) {
        auto it = std::search(out.data(), out.data() + out.size(),
                              std::begin(kPrivKeyCborHeader), std::end(kPrivKeyCborHeader));
        if (it == out.data() + out.size() ||
            static_cast<size_t>((out.data() + out.size()) - it) < sizeof(kPrivKeyCborHeader) + 32) {
            crypto::secureZero(out.data(), out.size());
            return makeError(ErrorCode::Internal, "migration: failed to locate user_private_key slot");
        }
        std::memcpy(it + sizeof(kPrivKeyCborHeader), account.user_private_key.data(), 32);
    }
    return out;
}

Result<MigrationAccountData> decodeAccountDataCbor(crypto::SecretBytes& acc_bytes) {
    // Extrahujeme a okamzite vynulujeme user_private_key PRIMO v SecretBytes bufferu
    // pred volanim codec::decodeCbor, aby CborValue::bytes_ nikdy nedostalo kopii tajneho klice!
    crypto::SecretBytes extracted_priv;
    auto hdr_it = std::search(acc_bytes.data(), acc_bytes.data() + acc_bytes.size(),
                              std::begin(kPrivKeyCborHeader), std::end(kPrivKeyCborHeader));
    if (hdr_it != acc_bytes.data() + acc_bytes.size() &&
        static_cast<size_t>((acc_bytes.data() + acc_bytes.size()) - hdr_it) >= sizeof(kPrivKeyCborHeader) + 32) {
        uint8_t* key_ptr = hdr_it + sizeof(kPrivKeyCborHeader);
        extracted_priv = crypto::SecretBytes(ByteView(key_ptr, 32));
        crypto::secureZero(key_ptr, 32);
    }

    auto val = codec::decodeCbor(acc_bytes.view());
    crypto::secureZero(acc_bytes.data(), acc_bytes.size());
    if (!val.ok()) {
        if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
        return val.error();
    }
    const codec::CborValue& m = val.value();
    if (!m.isMap()) {
        if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
        return makeError(ErrorCode::Format, "migration: account CBOR must be map");
    }

    const auto* v_v = m.find("version");
    if (v_v == nullptr) v_v = m.find("v");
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
        if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
        return makeError(ErrorCode::Format, "migration: invalid account CBOR fields");
    }

    MigrationAccountData out;
    if (const auto* uid_v = m.find("user_id"); uid_v != nullptr) {
        if (!uid_v->isText()) {
            if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
            return makeError(ErrorCode::Format, "migration: user_id must be text");
        }
        out.user_id = std::string(uid_v->asText());
    }
    std::memcpy(out.user_fp.data(), fp_v->asBytes().data(), 32);
    if (const auto* upk_v = m.find("user_public_key"); upk_v != nullptr) {
        if (!upk_v->isBytes() || (!upk_v->asBytes().empty() && upk_v->asBytes().size() != 65)) {
            if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
            return makeError(ErrorCode::Format, "migration: user_public_key must be empty or 65 B");
        }
        out.user_public_key.assign(upk_v->asBytes().begin(), upk_v->asBytes().end());
    }
    if (!pk_v->asBytes().empty()) {
        if (pk_v->asBytes().size() != 32 || extracted_priv.size() != 32) {
            if (!extracted_priv.empty()) crypto::secureZero(extracted_priv.data(), extracted_priv.size());
            return makeError(ErrorCode::Format, "migration: user_private_key must be 32 B");
        }
        out.user_private_key = std::move(extracted_priv);
    } else if (!extracted_priv.empty()) {
        crypto::secureZero(extracted_priv.data(), extracted_priv.size());
    }
    out.primary_relay = std::string(pr_v->asText());
    if (!psk_v->asBytes().empty()) {
        if (psk_v->asBytes().size() != 32) {
            out.secureWipe();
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
            out.secureWipe();
            return makeError(ErrorCode::Format, "migration: invalid secondary_relay");
        }
        RelayEndpointConfig ep;
        ep.host = std::string(host_v->asText());
        if (!sk_v->asBytes().empty()) {
            if (sk_v->asBytes().size() != 32) {
                out.secureWipe();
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
        out.secureWipe();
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
    m.set("version", codec::CborValue::unsignedInteger(1));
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

    const auto* v_v = m.find("version");
    if (v_v == nullptr) v_v = m.find("v");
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
        const auto* id_v = item.find("blob_id");
        const auto* sz_v = item.find("size");
        const auto* h_v  = item.find("sha256");
        if (!id_v || !id_v->isBytesOfSize(BlobId{}.size()) || !sz_v || !sz_v->isUnsigned() ||
            !h_v || !h_v->isBytesOfSize(32) || sz_v->asUnsigned() > kMaxBlobSizeBytes) {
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

    const uint8_t kdf_id = options.use_legacy_pbkdf2 ? kKdfIdPbkdf2Hkdf : kKdfIdArgon2idHkdf;
    if (const Status bounds_st = validateKdfBounds(kdf_id, options.kdf_mem_kib,
                                                   options.kdf_iterations, options.kdf_parallelism);
        !bounds_st.ok()) {
        return bounds_st;
    }

    std::error_code ec;
    const fs::path out_path = v2Utf8Path(out_file_path);
    if (out_path.has_parent_path() && !out_path.parent_path().empty()) {
        fs::create_directories(out_path.parent_path(), ec);
    }

    // 1. Atomicky sifrovany staging snapshot DB (0 B plaintextu na disku, max 64 KiB v RAM!).
    auto staging_key_res = crypto::randomSecret(crypto::kAeadKeySize);
    if (!staging_key_res.ok()) return staging_key_res.error();
    crypto::SecretBytes staging_key = std::move(staging_key_res.value());

    const std::string stage_dir = out_file_path + ".exp_stage_" + randomHexSuffix();
    const fs::path stage_dir_fs = v2Utf8Path(stage_dir);
    fs::create_directories(stage_dir_fs, ec);
    if (ec) {
        return makeError(ErrorCode::Io, "migration: cannot create export staging directory");
    }
#if !defined(_WIN32)
    (void)::chmod(stage_dir_fs.c_str(), 0700);
#endif
    StagingDirGuard stage_guard(stage_dir);
    const std::string stage_db_path = v2PathToUtf8(stage_dir_fs / "stage.db");

    auto db_info_res = store.exportToEncryptedStagingDb(stage_db_path, staging_key.view());
    if (!db_info_res.ok()) return db_info_res.error();
    if (db_info_res.value().db_size > kMaxBackupDbSizeBytes) {
        return makeError(ErrorCode::InvalidArgument, "migration: DB exceeds 256 MiB backup limit");
    }

    // H-03: Doplnime pripadna chybejici pole uctu z perzistovane account_identity tabulky v store.
    MigrationAccountData merged_account = account;
    if (auto stored_id = store.loadAccountIdentity(); stored_id.ok() && stored_id.value().has_value()) {
        const auto& sid = *stored_id.value();
        if (merged_account.user_id.empty()) merged_account.user_id = sid.user_id;
        const bool fp_zero = std::all_of(merged_account.user_fp.begin(), merged_account.user_fp.end(),
                                         [](uint8_t b) { return b == 0; });
        if (fp_zero) merged_account.user_fp = sid.user_fp;
        if (merged_account.user_public_key.empty()) merged_account.user_public_key = sid.user_public_key;
        if (merged_account.signed_device_list.empty()) merged_account.signed_device_list = sid.signed_device_list;
        if (merged_account.primary_relay.empty()) merged_account.primary_relay = sid.primary_relay;
        if (!merged_account.primary_service_key.has_value()) {
            merged_account.primary_service_key = sid.primary_service_key;
        }
        if (!merged_account.secondary_relay.has_value() && !sid.secondary_relay_host.empty()) {
            RelayEndpointConfig sec;
            sec.host        = sid.secondary_relay_host;
            sec.service_key = sid.secondary_service_key;
            merged_account.secondary_relay = std::move(sec);
        }
    }

    // 2. Zakodovani uctu do SecretBytes bez kopie user_private_key v CborValue.
    auto acc_cbor_res = encodeAccountDataCbor(merged_account);
    merged_account.secureWipe();
    if (!acc_cbor_res.ok()) return acc_cbor_res.error();
    crypto::SecretBytes account_cbor = std::move(acc_cbor_res.value());
    auto wipe_acc = [&]() noexcept {
        if (!account_cbor.empty()) crypto::secureZero(account_cbor.data(), account_cbor.size());
    };
    auto acc_hash = crypto::sha256(account_cbor.view());
    if (!acc_hash.ok()) {
        wipe_acc();
        return acc_hash.error();
    }

    // 3. Priprava manifestu (vcetne streamovaneho SHA-256 blobu po 64 KiB).
    BackupManifest mf;
    mf.db_size        = db_info_res.value().db_size;
    mf.db_sha256      = db_info_res.value().db_sha256;
    mf.account_size   = account_cbor.size();
    mf.account_sha256 = acc_hash.value();

    if (options.include_blobs && blob_store != nullptr) {
        auto ids_res = blob_store->listBlobIds();
        if (!ids_res.ok()) {
            wipe_acc();
            return ids_res.error();
        }
        std::vector<uint8_t> read_buf(kMigrationChunkPlainBytes);
        for (const BlobId& bid : ids_res.value()) {
            auto sz_res = blob_store->blobPlainSize(bid);
            if (!sz_res.ok()) {
                crypto::secureZero(read_buf.data(), read_buf.size());
                wipe_acc();
                return sz_res.error();
            }
            Sha256Stream sha;
            uint64_t off = 0;
            while (off < sz_res.value()) {
                const size_t want = static_cast<size_t>(std::min<uint64_t>(read_buf.size(), sz_res.value() - off));
                auto rd = blob_store->readAt(bid, off, std::span<uint8_t>(read_buf.data(), want));
                if (!rd.ok() || rd.value() != want) {
                    crypto::secureZero(read_buf.data(), read_buf.size());
                    wipe_acc();
                    return rd.ok() ? makeError(ErrorCode::Io, "migration: short blob read") : rd.error();
                }
                sha.update(ByteView(read_buf.data(), want));
                off += want;
            }
            ManifestBlobEntry entry;
            entry.blob_id    = bid;
            entry.size_bytes = sz_res.value();
            entry.sha256     = sha.finish();
            mf.blobs.push_back(entry);
        }
        crypto::secureZero(read_buf.data(), read_buf.size());
    }

    std::vector<uint8_t> manifest_cbor = encodeManifestCbor(mf);
    auto manifest_hash = crypto::sha256(manifest_cbor);
    if (!manifest_hash.ok()) {
        wipe_acc();
        return manifest_hash.error();
    }

    // 4. Hlavicka .apbackup (51 B) + Argon2id KDF.
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> base_nonce{};
    if (const Status st = crypto::randomBytes(salt); !st.ok()) {
        wipe_acc();
        return st;
    }
    if (const Status st = crypto::randomBytes(base_nonce); !st.ok()) {
        wipe_acc();
        return st;
    }

    std::vector<uint8_t> header;
    header.reserve(kMigrationHeaderBytes);
    header.insert(header.end(), kBackupMagic.begin(), kBackupMagic.end());
    header.push_back(kdf_id);
    header.push_back(kAeadIdAes256Gcm);
    appendBe32(header, options.kdf_mem_kib);
    appendBe32(header, options.kdf_iterations);
    appendBe32(header, options.kdf_parallelism);
    header.push_back((options.include_blobs && !mf.blobs.empty()) ? kFlagIncludeBlobs : 0u);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), base_nonce.begin(), base_nonce.end());

    auto header_hash = crypto::sha256(header);
    if (!header_hash.ok()) {
        wipe_acc();
        return header_hash.error();
    }
    auto key_res = deriveBackupKey(passphrase, kdf_id, salt, options.kdf_mem_kib,
                                   options.kdf_iterations, options.kdf_parallelism, header);
    if (!key_res.ok()) {
        wipe_acc();
        return key_res.error();
    }
    crypto::SecretBytes key = std::move(key_res.value());

    // 5. Streamovany zapis do docasneho souboru + atomicky rename (bez drzeni db_size v RAM!).
    const std::string tmp_path = out_file_path + ".tmp";
    const fs::path tmp_path_fs = v2Utf8Path(tmp_path);
    {
        FileGuard fg(fopenUtf8(tmp_path, "wb"));
        if (fg.fp == nullptr) {
            wipe_acc();
            return makeError(ErrorCode::Io, "migration: cannot open output .apbackup file");
        }
        if (std::fwrite(header.data(), 1, header.size(), fg.fp) != header.size()) {
            wipe_acc();
            return makeError(ErrorCode::Io, "migration: failed to write header");
        }

        ChunkedBackupWriter writer(fg.fp, key.view(), base_nonce, header_hash.value());
        std::vector<uint8_t> mf_prefix;
        appendBe32(mf_prefix, static_cast<uint32_t>(manifest_cbor.size()));

        Status st = writer.write(mf_prefix);
        if (st.ok()) st = writer.write(manifest_cbor);
        if (st.ok()) st = writer.write(manifest_hash.value());
        if (st.ok()) {
            st = ChatStoreV2::streamFromEncryptedStagingDb(
                stage_db_path, staging_key.view(), mf.db_size,
                [&](ByteView chunk) -> Status {
                    return writer.write(chunk);
                });
        }
        if (st.ok()) st = writer.write(account_cbor.view());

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
            wipe_acc();
            crypto::secureZero(key.data(), key.size());
            crypto::secureZero(staging_key.data(), staging_key.size());
            fs::remove(tmp_path_fs, ec);
            return st;
        }

        std::fflush(fg.fp);
#if !defined(_WIN32)
        (void)::fsync(fileno(fg.fp));
        (void)::chmod(tmp_path_fs.c_str(), 0600);
#endif
    }

    wipe_acc();
    crypto::secureZero(key.data(), key.size());
    crypto::secureZero(staging_key.data(), staging_key.size());

    fs::rename(tmp_path_fs, out_path, ec);
    if (ec) {
        fs::remove(tmp_path_fs, ec);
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
    if (!dest_store.isOpen()) {
        return makeError(ErrorCode::Busy, "migration: destination store is closed");
    }

    FileGuard fg(fopenUtf8(in_file_path, "rb"));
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
    const uint8_t  kdf_id      = header[8];
    const uint8_t  aead_id     = header[9];
    const uint32_t kdf_mem_kib = readBe32(header.data() + 10);
    const uint32_t kdf_iter    = readBe32(header.data() + 14);
    const uint32_t kdf_par     = readBe32(header.data() + 18);
    if (aead_id != kAeadIdAes256Gcm) {
        return makeError(ErrorCode::Unsupported, "migration: unsupported .apbackup AEAD");
    }

    // STRIKTNI KONTROLA MEZI KDF PARAMETRU PRED VYPOCTEM KDF (ochrana proti CPU/RAM DoS)!
    if (const Status bounds_st = validateKdfBounds(kdf_id, kdf_mem_kib, kdf_iter, kdf_par); !bounds_st.ok()) {
        return bounds_st;
    }

    const ByteView salt(header.data() + 23, 16);
    std::array<uint8_t, 12> base_nonce{};
    std::memcpy(base_nonce.data(), header.data() + 39, 12);

    auto header_hash = crypto::sha256(header);
    if (!header_hash.ok()) return header_hash.error();

    auto key_res = deriveBackupKey(passphrase, kdf_id, salt, kdf_mem_kib, kdf_iter, kdf_par, header);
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

    // Striktni limit db_size <= 256 MiB a zarovnani na 4096 B.
    if (mf.db_size < 4096ull || mf.db_size > kMaxBackupDbSizeBytes || (mf.db_size % 4096ull) != 0) {
        wipe_key();
        return makeError(ErrorCode::InvalidArgument, "migration: db_size out of allowed bounds (max 256 MiB)");
    }
    if (mf.account_size == 0 || mf.account_size > kMaxAccountCborBytes) {
        wipe_key();
        return makeError(ErrorCode::Format, "migration: account_size out of allowed bounds");
    }

    // 2. Vytvoreni docasneho sifrovaneho staging adresare PRED jakymkoli zasahem do zive DB!
    auto staging_key_res = crypto::randomSecret(crypto::kAeadKeySize);
    if (!staging_key_res.ok()) {
        wipe_key();
        return staging_key_res.error();
    }
    crypto::SecretBytes staging_key = std::move(staging_key_res.value());
    auto wipe_staging_key = [&]() noexcept {
        if (!staging_key.empty()) crypto::secureZero(staging_key.data(), staging_key.size());
    };

    const fs::path dest_db_fs = v2Utf8Path(dest_store.dbPath());
    const fs::path stage_parent = dest_db_fs.has_parent_path() && !dest_db_fs.parent_path().empty()
                                      ? dest_db_fs.parent_path()
                                      : fs::temp_directory_path();
    const fs::path stage_dir_fs = stage_parent / (".apbackup_stage_" + randomHexSuffix());
    const std::string stage_dir = v2PathToUtf8(stage_dir_fs);
    std::error_code ec;
    fs::create_directories(stage_dir_fs, ec);
    if (ec) {
        wipe_staging_key();
        wipe_key();
        return makeError(ErrorCode::Io, "migration: cannot create import staging directory");
    }
#if !defined(_WIN32)
    (void)::chmod(stage_dir_fs.c_str(), 0700);
#endif
    StagingDirGuard stage_guard(stage_dir);
    const std::string stage_db_path = v2PathToUtf8(stage_dir_fs / "stage.db");

    // 3. Streamovany zapis a SHA-256 + quick_check overeni SQLite DB do sifrovaneho stagingu.
    if (const Status db_st = ChatStoreV2::writeEncryptedStagingDbFromStream(
            stage_db_path, staging_key.view(), mf.db_size, mf.db_sha256,
            [&](uint8_t* dst, size_t len) -> Status {
                return reader.readExact(dst, len);
            });
        !db_st.ok()) {
        wipe_staging_key();
        wipe_key();
        return db_st;
    }

    // 4. Nacteni, SHA-256 overeni a bezpecne dekodovani account CBOR (s nulovanim user_private_key).
    crypto::SecretBytes acc_bytes(static_cast<size_t>(mf.account_size));
    if (const Status st = reader.readExact(acc_bytes.data(), acc_bytes.size()); !st.ok()) {
        crypto::secureZero(acc_bytes.data(), acc_bytes.size());
        wipe_staging_key();
        wipe_key();
        return st;
    }
    auto acc_sha_calc = crypto::sha256(acc_bytes.view());
    if (!acc_sha_calc.ok() || !crypto::constantTimeEqual(acc_sha_calc.value(), mf.account_sha256)) {
        crypto::secureZero(acc_bytes.data(), acc_bytes.size());
        wipe_staging_key();
        wipe_key();
        return makeError(ErrorCode::VerificationFailed, "migration: account CBOR SHA-256 mismatch");
    }
    auto acc_res = decodeAccountDataCbor(acc_bytes);
    if (!acc_res.ok()) {
        wipe_staging_key();
        wipe_key();
        return acc_res.error();
    }

    // 5. Rozbaleni a finalizeBlob overeni VSECH blobu do sifrovaneho staging BlobStoreV2.
    std::unique_ptr<BlobStoreV2> stage_blobs;
    if (!mf.blobs.empty() && dest_blob_store != nullptr) {
        auto sb_res = BlobStoreV2::open(stage_dir, staging_key.clone());
        if (!sb_res.ok()) {
            acc_res.value().secureWipe();
            wipe_staging_key();
            wipe_key();
            return sb_res.error();
        }
        stage_blobs = std::move(sb_res.value());
    }

    if (!mf.blobs.empty()) {
        std::vector<uint8_t> block_buf(kBlobChunkPlainBytes);
        for (const auto& be : mf.blobs) {
            if (!stage_blobs) {
                uint64_t rem = be.size_bytes;
                Sha256Stream skip_sha;
                while (rem > 0) {
                    const size_t take = static_cast<size_t>(std::min<uint64_t>(block_buf.size(), rem));
                    if (const Status st = reader.readExact(block_buf.data(), take); !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_staging_key();
                        wipe_key();
                        return st;
                    }
                    skip_sha.update(ByteView(block_buf.data(), take));
                    rem -= take;
                }
                if (!crypto::constantTimeEqual(skip_sha.finish(), be.sha256)) {
                    crypto::secureZero(block_buf.data(), block_buf.size());
                    acc_res.value().secureWipe();
                    wipe_staging_key();
                    wipe_key();
                    return makeError(ErrorCode::VerificationFailed, "migration: blob SHA-256 mismatch");
                }
                continue;
            }
            if (be.size_bytes == 0) {
                if (const Status st = stage_blobs->writeChunk(be.blob_id, 0, ByteView{}, true); !st.ok()) {
                    crypto::secureZero(block_buf.data(), block_buf.size());
                    acc_res.value().secureWipe();
                    wipe_staging_key();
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
                        wipe_staging_key();
                        wipe_key();
                        return st;
                    }
                    const bool is_final = (off + take >= be.size_bytes);
                    if (const Status st = stage_blobs->writeChunk(
                            be.blob_id, off, ByteView(block_buf.data(), take), is_final);
                        !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_staging_key();
                        wipe_key();
                        return st;
                    }
                    off += take;
                }
            }
            if (const Status st = stage_blobs->finalizeBlob(be.blob_id, be.sha256); !st.ok()) {
                crypto::secureZero(block_buf.data(), block_buf.size());
                acc_res.value().secureWipe();
                wipe_staging_key();
                wipe_key();
                return st;
            }
        }
        crypto::secureZero(block_buf.data(), block_buf.size());
    }

    // 6. KRITICKE: Overime konec streamu (verifyEof) JESTE PRED jakymkoli prepsanim zive DB nebo blobu!
    if (const Status st = reader.verifyEof(); !st.ok()) {
        acc_res.value().secureWipe();
        wipe_staging_key();
        wipe_key();
        return st;
    }

    wipe_key();

    // 7. Vse je 100 % kryptograficky overeno ve stagingu -> nyni teprve prepiseme zivou DB a bloby!
    if (const Status st = dest_store.replaceFromEncryptedStagingDb(stage_db_path, staging_key.view()); !st.ok()) {
        acc_res.value().secureWipe();
        wipe_staging_key();
        return st;
    }

    size_t blobs_imported = 0;
    if (stage_blobs && dest_blob_store != nullptr) {
        std::vector<uint8_t> block_buf(kBlobChunkPlainBytes);
        for (const auto& be : mf.blobs) {
            if (be.size_bytes == 0) {
                if (const Status st = dest_blob_store->writeChunk(be.blob_id, 0, ByteView{}, true); !st.ok()) {
                    crypto::secureZero(block_buf.data(), block_buf.size());
                    acc_res.value().secureWipe();
                    wipe_staging_key();
                    return st;
                }
            } else {
                uint64_t off = 0;
                while (off < be.size_bytes) {
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(kBlobChunkPlainBytes, be.size_bytes - off));
                    auto rd = stage_blobs->readAt(be.blob_id, off, std::span<uint8_t>(block_buf.data(), take));
                    if (!rd.ok() || rd.value() != take) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_staging_key();
                        return rd.ok() ? makeError(ErrorCode::Io, "migration: short staged blob read")
                                       : rd.error();
                    }
                    const bool is_final = (off + take >= be.size_bytes);
                    if (const Status st = dest_blob_store->writeChunk(
                            be.blob_id, off, ByteView(block_buf.data(), take), is_final);
                        !st.ok()) {
                        crypto::secureZero(block_buf.data(), block_buf.size());
                        acc_res.value().secureWipe();
                        wipe_staging_key();
                        return st;
                    }
                    off += take;
                }
            }
            if (const Status st = dest_blob_store->finalizeBlob(be.blob_id, be.sha256); !st.ok()) {
                crypto::secureZero(block_buf.data(), block_buf.size());
                acc_res.value().secureWipe();
                wipe_staging_key();
                return st;
            }
            ++blobs_imported;
        }
        crypto::secureZero(block_buf.data(), block_buf.size());
    }

    if (stage_blobs) {
        (void)stage_blobs->cryptoShredAll();
        stage_blobs.reset();
    }
    wipe_staging_key();

    // H-03: Ulozime kompletni identitu uctu (user_id, account_fp, relay FQDN, service key pin,
    // signed_device_list) a nastaveni aplikace primo do cilove DB pro 100 % kontinuitu po migraci.
    MigrationAccountData restored_acc = std::move(acc_res.value());
    if (auto existing_id = dest_store.loadAccountIdentity();
        existing_id.ok() && existing_id.value().has_value()) {
        const auto& eid = *existing_id.value();
        if (restored_acc.user_id.empty()) restored_acc.user_id = eid.user_id;
        if (restored_acc.user_public_key.empty()) restored_acc.user_public_key = eid.user_public_key;
        if (restored_acc.signed_device_list.empty()) restored_acc.signed_device_list = eid.signed_device_list;
        if (restored_acc.primary_relay.empty()) restored_acc.primary_relay = eid.primary_relay;
        if (!restored_acc.primary_service_key.has_value()) {
            restored_acc.primary_service_key = eid.primary_service_key;
        }
        if (!restored_acc.secondary_relay.has_value() && !eid.secondary_relay_host.empty()) {
            RelayEndpointConfig sec;
            sec.host        = eid.secondary_relay_host;
            sec.service_key = eid.secondary_service_key;
            restored_acc.secondary_relay = std::move(sec);
        }
    }

    PersistedAccountIdentity persisted;
    persisted.user_id             = restored_acc.user_id;
    persisted.user_fp             = restored_acc.user_fp;
    persisted.user_public_key     = restored_acc.user_public_key;
    persisted.signed_device_list  = restored_acc.signed_device_list;
    persisted.primary_relay       = restored_acc.primary_relay;
    persisted.primary_service_key = restored_acc.primary_service_key;
    if (restored_acc.secondary_relay.has_value()) {
        persisted.secondary_relay_host  = restored_acc.secondary_relay->host;
        persisted.secondary_service_key = restored_acc.secondary_relay->service_key;
    }
    if (const Status id_st = dest_store.saveAccountIdentity(persisted); !id_st.ok()) {
        restored_acc.secureWipe();
        return id_st;
    }
    if (const Status app_st = dest_store.saveAppSettings(restored_acc.app_settings); !app_st.ok()) {
        restored_acc.secureWipe();
        return app_st;
    }

    BackupImportResult out;
    out.account           = std::move(restored_acc);
    out.blobs_imported    = blobs_imported;
    out.db_bytes_restored = mf.db_size;
    return out;
}

Result<crypto::SecretBytes> computeArgon2idForTesting(ByteView password, ByteView salt,
                                                      uint32_t mem_kib, uint32_t iterations,
                                                      uint32_t parallelism, size_t out_len,
                                                      ByteView secret, ByteView associated_data) {
    return computeArgon2idRaw(password, salt, mem_kib, iterations, parallelism, out_len,
                              secret, associated_data);
}

}  // namespace apchat::v2
