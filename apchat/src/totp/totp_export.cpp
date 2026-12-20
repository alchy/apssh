// @component apchat_totp
// @purpose   Implementace RFC 9106 Argon2id (s Blake2b), .aptotp exportu/importu, Unicode NFC a offline multi-QR (Base45 + AQ1 Argon2id).
// @depends   core, crypto
// @thread    any
#include <apchat/totp/totp_export.h>

#include "utf8_nfc_tables.h"

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstring>

namespace apchat::totp {
namespace {

constexpr uint8_t kAptotpMagic[8]           = {'A', 'P', 'T', 'O', 'T', 'P', 0x00, 0x01};
constexpr uint8_t kKdfIdArgon2id            = 0x01;
constexpr uint8_t kAeadIdAes256Gcm          = 0x01;
constexpr uint8_t kAptotpFlagPadded         = 0x01;
constexpr uint8_t kMultiQrMagic[3]          = {'A', 'Q', '1'};
constexpr uint8_t kMultiQrFlagArgon2id      = 0x01;
constexpr uint8_t kMultiQrKdfFlagFastTest   = 0x01;
constexpr size_t  kMultiQrBlobKdfPrefixSize = 4 + 4 + 1 + 1 + 16;   // 26 B
constexpr char    kBase45Alphabet[46]       = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
constexpr char    kCrockfordAlpha[33]       = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// --- Pomocne funkce pro endianitu ---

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

void appendBe16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void appendBe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

uint16_t readBe16(ByteView s) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(s[0]) << 8) | static_cast<uint16_t>(s[1]));
}

uint32_t readBe32(ByteView s) noexcept {
    return (static_cast<uint32_t>(s[0]) << 24) | (static_cast<uint32_t>(s[1]) << 16) |
           (static_cast<uint32_t>(s[2]) << 8) | static_cast<uint32_t>(s[3]);
}

// =================================================================================================
// RFC 7693 BLAKE2b (bez klice, out_len 1..64 B) - pro RFC 9106 Argon2id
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
        for (size_t i = 0; i < 8; ++i) v[i + 8] = kBlake2bIv[i];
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

// =================================================================================================
// RFC 9106 Argon2id
// =================================================================================================

using Argon2Block = std::array<uint64_t, 128>;   // 1024 B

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

// =================================================================================================
// Prisny deterministicky mini-CBOR kodek pro TOTP export (uvnitr izolovane enklavy bez ap_codec)
// =================================================================================================

constexpr size_t cborHeadSize(uint64_t val) noexcept {
    if (val < 24) return 1;
    if (val <= 0xFFu) return 2;
    if (val <= 0xFFFFu) return 3;
    if (val <= 0xFFFFFFFFull) return 5;
    return 9;
}

constexpr size_t cborTextSize(std::string_view s) noexcept {
    return cborHeadSize(s.size()) + s.size();
}

constexpr size_t cborBytesSize(size_t len) noexcept {
    return cborHeadSize(len) + len;
}

void cborWriteHead(std::span<uint8_t> dst, size_t& pos, uint8_t major, uint64_t val) noexcept {
    const uint8_t m = static_cast<uint8_t>(major << 5);
    if (val < 24) {
        dst[pos++] = static_cast<uint8_t>(m | val);
    } else if (val <= 0xFFu) {
        dst[pos++] = static_cast<uint8_t>(m | 24u);
        dst[pos++] = static_cast<uint8_t>(val);
    } else if (val <= 0xFFFFu) {
        dst[pos++] = static_cast<uint8_t>(m | 25u);
        dst[pos++] = static_cast<uint8_t>((val >> 8) & 0xFFu);
        dst[pos++] = static_cast<uint8_t>(val & 0xFFu);
    } else if (val <= 0xFFFFFFFFull) {
        dst[pos++] = static_cast<uint8_t>(m | 26u);
        dst[pos++] = static_cast<uint8_t>((val >> 24) & 0xFFu);
        dst[pos++] = static_cast<uint8_t>((val >> 16) & 0xFFu);
        dst[pos++] = static_cast<uint8_t>((val >> 8) & 0xFFu);
        dst[pos++] = static_cast<uint8_t>(val & 0xFFu);
    } else {
        dst[pos++] = static_cast<uint8_t>(m | 27u);
        for (int shift = 56; shift >= 0; shift -= 8) {
            dst[pos++] = static_cast<uint8_t>((val >> shift) & 0xFFu);
        }
    }
}

void cborWriteText(std::span<uint8_t> dst, size_t& pos, std::string_view s) noexcept {
    cborWriteHead(dst, pos, 3, s.size());
    if (!s.empty()) {
        std::memcpy(dst.data() + pos, s.data(), s.size());
        pos += s.size();
    }
}

void cborWriteBytes(std::span<uint8_t> dst, size_t& pos, ByteView b) noexcept {
    cborWriteHead(dst, pos, 2, b.size());
    if (!b.empty()) {
        std::memcpy(dst.data() + pos, b.data(), b.size());
        pos += b.size();
    }
}

bool cborReadHead(ByteView data, size_t& pos, uint8_t& major, uint64_t& val) noexcept {
    if (pos >= data.size()) return false;
    const uint8_t b = data[pos++];
    major = static_cast<uint8_t>(b >> 5);
    const uint8_t ai = static_cast<uint8_t>(b & 0x1Fu);
    if (ai < 24) {
        val = ai;
        return true;
    }
    if (ai == 24) {
        if (pos + 1 > data.size()) return false;
        val = data[pos++];
        return val >= 24;
    }
    if (ai == 25) {
        if (pos + 2 > data.size()) return false;
        val = readBe16(data.subspan(pos, 2));
        pos += 2;
        return val > 0xFFu;
    }
    if (ai == 26) {
        if (pos + 4 > data.size()) return false;
        val = readBe32(data.subspan(pos, 4));
        pos += 4;
        return val > 0xFFFFu;
    }
    if (ai == 27) {
        if (pos + 8 > data.size()) return false;
        val = 0;
        for (size_t i = 0; i < 8; ++i) val = (val << 8) | data[pos + i];
        pos += 8;
        return val > 0xFFFFFFFFull;
    }
    return false;
}

bool cborReadText(ByteView data, size_t& pos, std::string& out) {
    uint8_t  major = 0;
    uint64_t len   = 0;
    if (!cborReadHead(data, pos, major, len) || major != 3 || len > data.size() - pos) return false;
    out.assign(reinterpret_cast<const char*>(data.data() + pos), static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    return true;
}

bool cborReadBytes(ByteView data, size_t& pos, ByteView& out) noexcept {
    uint8_t  major = 0;
    uint64_t len   = 0;
    if (!cborReadHead(data, pos, major, len) || major != 2 || len > data.size() - pos) return false;
    out = data.subspan(pos, static_cast<size_t>(len));
    pos += static_cast<size_t>(len);
    return true;
}

bool cborReadUint(ByteView data, size_t& pos, uint64_t& out) noexcept {
    uint8_t major = 0;
    return cborReadHead(data, pos, major, out) && major == 0;
}

bool isSafeText(std::string_view s) noexcept {
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

Status validateExportEntry(const TotpEntry& e) {
    if (e.issuer.size() > kMaxEntryFieldBytes || e.account.size() > kMaxEntryFieldBytes ||
        !isSafeText(e.issuer) || !isSafeText(e.account)) {
        return makeError(ErrorCode::InvalidArgument, "totp_export: invalid issuer/account");
    }
    if (e.digits < 6 || e.digits > 8 || (e.period != 30 && e.period != 60)) {
        return makeError(ErrorCode::InvalidArgument, "totp_export: invalid digits or period");
    }
    if (e.secret.empty() || e.secret.size() > 1024) {
        return makeError(ErrorCode::InvalidArgument, "totp_export: invalid secret size");
    }
    return okStatus();
}

bool isSameExportCredential(const TotpEntry& a, const TotpEntry& b) noexcept {
    if (a.id == b.id) return true;
    if (a.algorithm != b.algorithm || a.digits != b.digits || a.period != b.period) return false;
    if (a.issuer != b.issuer || a.account != b.account) return false;
    return crypto::constantTimeEqual(a.secret.view(), b.secret.view());
}

Result<crypto::SecretBytes> encodeEntriesCbor(const std::vector<TotpEntry>& entries) {
    if (entries.size() > kMaxVaultEntries) {
        return makeError(ErrorCode::InvalidArgument, "totp_export: too many entries");
    }
    for (const auto& e : entries) {
        if (const Status st = validateExportEntry(e); !st.ok()) return st;
    }

    size_t total_size = cborHeadSize(2) + cborTextSize("v") + cborHeadSize(1) +
                        cborTextSize("entries") + cborHeadSize(entries.size());
    for (const auto& e : entries) {
        const std::string_view alg_name = totpAlgorithmName(e.algorithm);
        total_size += cborHeadSize(7)
                    + cborTextSize("id")      + cborBytesSize(e.id.size())
                    + cborTextSize("alg")     + cborTextSize(alg_name)
                    + cborTextSize("digits")  + cborHeadSize(e.digits)
                    + cborTextSize("issuer")  + cborTextSize(e.issuer)
                    + cborTextSize("period")  + cborHeadSize(e.period)
                    + cborTextSize("secret")  + cborBytesSize(e.secret.size())
                    + cborTextSize("account") + cborTextSize(e.account);
    }

    crypto::SecretBytes out(total_size);
    std::span<uint8_t> dst = out.mutableView();
    size_t pos = 0;

    cborWriteHead(dst, pos, 5, 2);
    cborWriteText(dst, pos, "v");
    cborWriteHead(dst, pos, 0, 1);
    cborWriteText(dst, pos, "entries");
    cborWriteHead(dst, pos, 4, entries.size());

    for (const auto& e : entries) {
        cborWriteHead(dst, pos, 5, 7);
        cborWriteText(dst, pos, "id");
        cborWriteBytes(dst, pos, e.id);
        cborWriteText(dst, pos, "alg");
        cborWriteText(dst, pos, totpAlgorithmName(e.algorithm));
        cborWriteText(dst, pos, "digits");
        cborWriteHead(dst, pos, 0, e.digits);
        cborWriteText(dst, pos, "issuer");
        cborWriteText(dst, pos, e.issuer);
        cborWriteText(dst, pos, "period");
        cborWriteHead(dst, pos, 0, e.period);
        cborWriteText(dst, pos, "secret");
        cborWriteBytes(dst, pos, e.secret.view());
        cborWriteText(dst, pos, "account");
        cborWriteText(dst, pos, e.account);
    }
    assert(pos == total_size);
    return out;
}

Result<std::vector<TotpEntry>> decodeEntriesCbor(ByteView cbor) {
    size_t   pos   = 0;
    uint8_t  major = 0;
    uint64_t count = 0;
    if (!cborReadHead(cbor, pos, major, count) || major != 5 || count != 2) {
        return makeError(ErrorCode::Format, "totp_export: invalid root CBOR map");
    }

    std::string key;
    uint64_t    ver = 0;
    if (!cborReadText(cbor, pos, key) || key != "v" || !cborReadUint(cbor, pos, ver) || ver != 1) {
        return makeError(ErrorCode::Format, "totp_export: invalid version");
    }

    uint64_t arr_len = 0;
    if (!cborReadText(cbor, pos, key) || key != "entries" ||
        !cborReadHead(cbor, pos, major, arr_len) || major != 4 || arr_len > kMaxVaultEntries) {
        return makeError(ErrorCode::Format, "totp_export: invalid entries array");
    }

    std::vector<TotpEntry> entries;
    entries.reserve(static_cast<size_t>(arr_len));

    for (uint64_t i = 0; i < arr_len; ++i) {
        uint64_t map_len = 0;
        if (!cborReadHead(cbor, pos, major, map_len) || major != 5 || map_len != 7) {
            return makeError(ErrorCode::Format, "totp_export: invalid entry map");
        }

        TotpEntry   e;
        ByteView    id_view;
        std::string alg_str;
        uint64_t    digits_v = 0;
        uint64_t    period_v = 0;
        ByteView    sec_view;

        if (!cborReadText(cbor, pos, key) || key != "id" || !cborReadBytes(cbor, pos, id_view) || id_view.size() != 16) {
            return makeError(ErrorCode::Format, "totp_export: invalid entry id");
        }
        std::memcpy(e.id.data(), id_view.data(), 16);

        if (!cborReadText(cbor, pos, key) || key != "alg" || !cborReadText(cbor, pos, alg_str)) {
            return makeError(ErrorCode::Format, "totp_export: invalid entry alg");
        }
        if (alg_str == "SHA1") {
            e.algorithm = TotpAlgorithm::Sha1;
        } else if (alg_str == "SHA256") {
            e.algorithm = TotpAlgorithm::Sha256;
        } else if (alg_str == "SHA512") {
            e.algorithm = TotpAlgorithm::Sha512;
        } else {
            return makeError(ErrorCode::Format, "totp_export: unknown algorithm");
        }

        if (!cborReadText(cbor, pos, key) || key != "digits" || !cborReadUint(cbor, pos, digits_v) ||
            digits_v < 6 || digits_v > 8) {
            return makeError(ErrorCode::Format, "totp_export: invalid digits");
        }
        e.digits = static_cast<uint8_t>(digits_v);

        if (!cborReadText(cbor, pos, key) || key != "issuer" || !cborReadText(cbor, pos, e.issuer)) {
            return makeError(ErrorCode::Format, "totp_export: invalid issuer");
        }

        if (!cborReadText(cbor, pos, key) || key != "period" || !cborReadUint(cbor, pos, period_v) ||
            (period_v != 30 && period_v != 60)) {
            return makeError(ErrorCode::Format, "totp_export: invalid period");
        }
        e.period = static_cast<uint32_t>(period_v);

        if (!cborReadText(cbor, pos, key) || key != "secret" || !cborReadBytes(cbor, pos, sec_view)) {
            return makeError(ErrorCode::Format, "totp_export: invalid secret");
        }
        e.secret = crypto::SecretBytes(sec_view);

        if (!cborReadText(cbor, pos, key) || key != "account" || !cborReadText(cbor, pos, e.account)) {
            return makeError(ErrorCode::Format, "totp_export: invalid account");
        }

        if (const Status st = validateExportEntry(e); !st.ok()) {
            return makeError(ErrorCode::Format, st.message);
        }

        // L-25: Deduplikace podle id i podle (issuer, account, algorithm, digits, period, secret).
        bool duplicate = false;
        for (const auto& existing : entries) {
            if (isSameExportCredential(existing, e)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            entries.push_back(std::move(e));
        }
    }

    if (pos != cbor.size()) {
        return makeError(ErrorCode::Format, "totp_export: trailing CBOR bytes");
    }
    return entries;
}

// --- CRC-16/CCITT-FALSE a Argon2id pro Multi-QR (M-13) ---

uint16_t computeCrc16Ccitt(ByteView header_prefix, ByteView payload) noexcept {
    uint16_t crc = 0xFFFFu;
    auto feed = [&crc](ByteView bytes) {
        for (const uint8_t b : bytes) {
            crc ^= static_cast<uint16_t>(b) << 8;
            for (int bit = 0; bit < 8; ++bit) {
                if ((crc & 0x8000u) != 0) {
                    crc = static_cast<uint16_t>((crc << 1) ^ 0x1021u);
                } else {
                    crc = static_cast<uint16_t>(crc << 1);
                }
            }
        }
    };
    feed(header_prefix);
    feed(payload);
    return crc;
}

bool isValidPin6(std::string_view pin6) noexcept {
    if (pin6.size() != kMultiQrPinDigits) return false;
    for (const char ch : pin6) {
        if (ch < '0' || ch > '9') return false;
    }
    return true;
}

Result<crypto::SecretBytes> deriveMultiQrArgon2Key(ByteView qr_key, const TransferId& transfer_id,
                                                   std::string_view pin6, ByteView salt,
                                                   const Argon2idParams& params) {
    if (qr_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: qr_key must be 32 bytes");
    }
    if (!isValidPin6(pin6)) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: pin must be exactly 6 digits");
    }
    if (salt.size() != 16) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: salt must be 16 bytes");
    }
    constexpr std::string_view kAdPrefix = "totp-qr-v2";
    std::array<uint8_t, 18> assoc{};
    std::memcpy(assoc.data(), kAdPrefix.data(), kAdPrefix.size());
    std::memcpy(assoc.data() + kAdPrefix.size(), transfer_id.data(), transfer_id.size());

    const ByteView pin_view(reinterpret_cast<const uint8_t*>(pin6.data()), pin6.size());
    auto key = argon2idDerive(pin_view, salt, params, crypto::kAeadKeySize, qr_key, assoc);
    crypto::secureZero(assoc.data(), assoc.size());
    return key;
}

std::array<uint8_t, 11 + kMultiQrBlobKdfPrefixSize> buildMultiQrAad(const TransferId& transfer_id,
                                                                    ByteView kdf_prefix) noexcept {
    assert(kdf_prefix.size() == kMultiQrBlobKdfPrefixSize);
    std::array<uint8_t, 11 + kMultiQrBlobKdfPrefixSize> aad{};
    std::memcpy(aad.data(), kMultiQrMagic, 3);
    std::memcpy(aad.data() + 3, transfer_id.data(), 8);
    std::memcpy(aad.data() + 11, kdf_prefix.data(), kMultiQrBlobKdfPrefixSize);
    return aad;
}

int base45CharVal(char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'Z') return 10 + (ch - 'A');
    switch (ch) {
        case ' ': return 36;
        case '$': return 37;
        case '%': return 38;
        case '*': return 39;
        case '+': return 40;
        case '-': return 41;
        case '.': return 42;
        case '/': return 43;
        case ':': return 44;
        default:  return -1;
    }
}

// =================================================================================================
// UTF-8 NFC normalizace pro prenosove fraze (cisty C++20 bez ICU, L-24)
// =================================================================================================

template <typename T>
struct VectorWiper {
    std::vector<T>& vec;
    ~VectorWiper() {
        if (!vec.empty()) {
            crypto::secureZero(vec.data(), vec.size() * sizeof(T));
        }
    }
};

constexpr char32_t kHangulSBase  = 0xAC00;
constexpr char32_t kHangulLBase  = 0x1100;
constexpr char32_t kHangulVBase  = 0x1161;
constexpr char32_t kHangulTBase  = 0x11A7;
constexpr char32_t kHangulLCount = 19;
constexpr char32_t kHangulVCount = 21;
constexpr char32_t kHangulTCount = 28;
constexpr char32_t kHangulNCount = kHangulVCount * kHangulTCount;
constexpr char32_t kHangulSCount = kHangulLCount * kHangulNCount;

uint8_t combiningClass(char32_t cp) noexcept {
    if (cp >= 0x0300 && cp <= 0x036F) {
        return detail::kCombiningClass0300[static_cast<size_t>(cp - 0x0300)];
    }
    if (cp >= 0x0610 && cp <= 0x06ED) {
        return detail::kCombiningClass0610[static_cast<size_t>(cp - 0x0610)];
    }
    if (cp == 0x3099 || cp == 0x309A) {
        return 8;
    }
    return 0;
}

bool isUncoveredCombiningOrAmbiguous(char32_t cp) noexcept {
    const auto& ranges = detail::kUncoveredCombiningRanges;
    const uint32_t key = static_cast<uint32_t>(cp);
    const auto it = std::lower_bound(
        ranges.begin(), ranges.end(), key,
        [](const detail::CodepointRange& r, uint32_t k) { return r.last < k; });
    return it != ranges.end() && it->first <= key && key <= it->last;
}

bool decodeUtf8(std::string_view input, std::vector<char32_t>& out) {
    out.clear();
    out.reserve(input.size());
    size_t i = 0;
    const size_t n = input.size();
    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(input[i]);
        if (b0 < 0x80u) {
            out.push_back(static_cast<char32_t>(b0));
            ++i;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            if ((b1 & 0xC0u) != 0x80u) return false;
            out.push_back((static_cast<char32_t>(b0 & 0x1Fu) << 6) | static_cast<char32_t>(b1 & 0x3Fu));
            i += 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xE0u && b1 < 0xA0u) return false;
            if (b0 == 0xEDu && b1 >= 0xA0u) return false;
            out.push_back((static_cast<char32_t>(b0 & 0x0Fu) << 12) |
                          (static_cast<char32_t>(b1 & 0x3Fu) << 6) |
                          static_cast<char32_t>(b2 & 0x3Fu));
            i += 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= n) return false;
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(input[i + 3]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            if (b0 == 0xF0u && b1 < 0x90u) return false;
            if (b0 == 0xF4u && b1 > 0x8Fu) return false;
            out.push_back((static_cast<char32_t>(b0 & 0x07u) << 18) |
                          (static_cast<char32_t>(b1 & 0x3Fu) << 12) |
                          (static_cast<char32_t>(b2 & 0x3Fu) << 6) |
                          static_cast<char32_t>(b3 & 0x3Fu));
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

size_t utf8CodepointLength(char32_t cp) noexcept {
    if (cp < 0x80u) return 1;
    if (cp < 0x800u) return 2;
    if (cp < 0x10000u) return 3;
    return 4;
}

void writeUtf8Codepoint(std::span<uint8_t> dst, size_t& pos, char32_t cp) noexcept {
    if (cp < 0x80u) {
        dst[pos++] = static_cast<uint8_t>(cp);
    } else if (cp < 0x800u) {
        dst[pos++] = static_cast<uint8_t>(0xC0u | (cp >> 6));
        dst[pos++] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x10000u) {
        dst[pos++] = static_cast<uint8_t>(0xE0u | (cp >> 12));
        dst[pos++] = static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
        dst[pos++] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
    } else {
        dst[pos++] = static_cast<uint8_t>(0xF0u | (cp >> 18));
        dst[pos++] = static_cast<uint8_t>(0x80u | ((cp >> 12) & 0x3Fu));
        dst[pos++] = static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu));
        dst[pos++] = static_cast<uint8_t>(0x80u | (cp & 0x3Fu));
    }
}

size_t countUtf8Codepoints(ByteView valid_utf8) noexcept {
    size_t count = 0;
    for (const uint8_t b : valid_utf8) {
        count += static_cast<size_t>(((b & 0xC0u) ^ 0x80u) != 0);
    }
    return count;
}

void decomposeCanonical(char32_t cp, std::vector<char32_t>& out) {
    if (cp >= kHangulSBase && cp < kHangulSBase + kHangulSCount) {
        const char32_t s_idx = cp - kHangulSBase;
        out.push_back(kHangulLBase + s_idx / kHangulNCount);
        out.push_back(kHangulVBase + (s_idx % kHangulNCount) / kHangulTCount);
        const char32_t t = kHangulTBase + s_idx % kHangulTCount;
        if (t != kHangulTBase) out.push_back(t);
        return;
    }
    const uint32_t key = static_cast<uint32_t>(cp);
    const auto& tbl = detail::kCanonicalDecomp;
    const auto it = std::lower_bound(tbl.begin(), tbl.end(), key,
                                     [](const detail::CanonicalPair& p, uint32_t k) { return p.composite < k; });
    if (it != tbl.end() && it->composite == key) {
        decomposeCanonical(static_cast<char32_t>(it->first), out);
        if (it->second != 0) {
            decomposeCanonical(static_cast<char32_t>(it->second), out);
        }
        return;
    }
    out.push_back(cp);
}

char32_t composeCanonicalPair(char32_t first, char32_t second) noexcept {
    // Hangul L + V -> LV
    if (first >= kHangulLBase && first < kHangulLBase + kHangulLCount &&
        second >= kHangulVBase && second < kHangulVBase + kHangulVCount) {
        return kHangulSBase + ((first - kHangulLBase) * kHangulVCount + (second - kHangulVBase)) * kHangulTCount;
    }
    // Hangul LV + T -> LVT
    if (first >= kHangulSBase && first < kHangulSBase + kHangulSCount &&
        ((first - kHangulSBase) % kHangulTCount) == 0 &&
        second > kHangulTBase && second < kHangulTBase + kHangulTCount) {
        return first + (second - kHangulTBase);
    }
    const uint32_t f = static_cast<uint32_t>(first);
    const uint32_t s = static_cast<uint32_t>(second);
    const auto& tbl = detail::kCanonicalComp;
    const auto it = std::lower_bound(
        tbl.begin(), tbl.end(), std::pair<uint32_t, uint32_t>{f, s},
        [](const detail::CanonicalPair& p, const std::pair<uint32_t, uint32_t>& k) {
            return (p.first < k.first) || (p.first == k.first && p.second < k.second);
        });
    if (it != tbl.end() && it->first == f && it->second == s) {
        return static_cast<char32_t>(it->composite);
    }
    return 0;
}

}  // namespace

// =================================================================================================
// Verejne API: Argon2id
// =================================================================================================

Result<crypto::SecretBytes> argon2idDerive(ByteView password, ByteView salt, const Argon2idParams& params,
                                           size_t out_len, ByteView secret, ByteView associated_data) {
    if (params.parallelism == 0 || params.iterations == 0 || out_len < 4 || out_len > 1024) {
        return makeError(ErrorCode::InvalidArgument, "argon2id: invalid parameters");
    }
    const uint32_t p = params.parallelism;
    if (params.mem_kib < 8u * p) {
        return makeError(ErrorCode::InvalidArgument, "argon2id: mem_kib must be >= 8 * parallelism");
    }
    if (salt.size() < 8) {
        return makeError(ErrorCode::InvalidArgument, "argon2id: salt must be at least 8 bytes");
    }

    const uint32_t m_prime        = 4u * p * (params.mem_kib / (4u * p));
    const uint32_t q              = m_prime / p;
    const uint32_t segment_length = q / 4u;
    constexpr uint32_t kVersion   = 0x13u;
    constexpr uint32_t kTypeId    = 2u;   // Argon2id

    std::array<uint8_t, 64> h0{};
    {
        Blake2bState st(64);
        st.updateLe32(p);
        st.updateLe32(static_cast<uint32_t>(out_len));
        st.updateLe32(params.mem_kib);
        st.updateLe32(params.iterations);
        st.updateLe32(kVersion);
        st.updateLe32(kTypeId);
        st.updateLe32(static_cast<uint32_t>(password.size()));
        st.update(password);
        st.updateLe32(static_cast<uint32_t>(salt.size()));
        st.update(salt);
        st.updateLe32(static_cast<uint32_t>(secret.size()));
        st.update(secret);
        st.updateLe32(static_cast<uint32_t>(associated_data.size()));
        st.update(associated_data);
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
    for (uint32_t pass = 0; pass < params.iterations; ++pass) {
        for (uint32_t slice = 0; slice < 4u; ++slice) {
            const bool data_independent = (pass == 0 && slice < 2u);
            for (uint32_t lane = 0; lane < p; ++lane) {
                if (data_independent) {
                    input_block.fill(0);
                    input_block[0] = pass;
                    input_block[1] = lane;
                    input_block[2] = slice;
                    input_block[3] = m_prime;
                    input_block[4] = params.iterations;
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

// =================================================================================================
// Verejne API: .aptotp export / import a NFC normalizace (L-24, L-25)
// =================================================================================================

Result<std::string> generateExportPassphrase() {
    std::array<uint8_t, 15> rnd{};
    if (const Status st = crypto::randomBytes(rnd); !st.ok()) return st;

    std::string out;
    out.reserve(24 + 5);
    for (size_t i = 0; i < 24; ++i) {
        if (i > 0 && (i % 4) == 0) out.push_back('-');
        const size_t   bit_pos  = i * 5;
        const size_t   byte_idx = bit_pos / 8;
        const size_t   bit_off  = bit_pos % 8;
        uint16_t       word     = static_cast<uint16_t>(rnd[byte_idx]) << 8;
        if (byte_idx + 1 < rnd.size()) word |= static_cast<uint16_t>(rnd[byte_idx + 1]);
        const uint8_t sym = static_cast<uint8_t>((word >> (11 - bit_off)) & 0x1Fu);
        out.push_back(kCrockfordAlpha[sym]);
    }
    crypto::secureZero(rnd.data(), rnd.size());
    return out;
}

Result<crypto::SecretBytes> normalizePassphraseNfc(std::string_view utf8_passphrase) {
    if (utf8_passphrase.size() > kMaxExportPassphraseBytes) {
        return makeError(ErrorCode::InvalidArgument, "aptotp: passphrase exceeds 1024 bytes");
    }

    std::vector<char32_t> codepoints;
    VectorWiper<char32_t> cp_wiper{codepoints};
    if (!decodeUtf8(utf8_passphrase, codepoints)) {
        return makeError(ErrorCode::InvalidArgument, "aptotp: passphrase is not valid UTF-8");
    }

    // L-24: Striktne odmitnout nepokryte kombinujici znacky nebo nepokryte kanonicky rozlozitelne znaky.
    for (const char32_t cp : codepoints) {
        if (isUncoveredCombiningOrAmbiguous(cp)) {
            return makeError(ErrorCode::InvalidArgument,
                             "aptotp: passphrase contains uncovered Unicode combining mark sequence");
        }
    }

    // 1. Kanonicky rozklad (NFD).
    std::vector<char32_t> decomposed;
    VectorWiper<char32_t> dec_wiper{decomposed};
    decomposed.reserve(codepoints.size() * 2);
    for (const char32_t cp : codepoints) {
        decomposeCanonical(cp, decomposed);
    }

    if (!decomposed.empty() && combiningClass(decomposed[0]) != 0) {
        return makeError(ErrorCode::InvalidArgument,
                         "aptotp: passphrase begins with defective combining mark without base starter");
    }

    // 2. Kanonicke razeni kombinujicich znaku podle CCC (UAX #15).
    size_t i = 0;
    while (i < decomposed.size()) {
        if (combiningClass(decomposed[i]) == 0) {
            ++i;
            continue;
        }
        size_t j = i + 1;
        while (j < decomposed.size() && combiningClass(decomposed[j]) != 0) {
            ++j;
        }
        std::stable_sort(decomposed.begin() + static_cast<std::ptrdiff_t>(i),
                         decomposed.begin() + static_cast<std::ptrdiff_t>(j),
                         [](char32_t a, char32_t b) { return combiningClass(a) < combiningClass(b); });
        i = j;
    }

    // 3. Kanonicke slozeni (NFC).
    std::vector<char32_t> composed;
    VectorWiper<char32_t> comp_wiper{composed};
    composed.reserve(decomposed.size());
    constexpr size_t kNoStarter = static_cast<size_t>(-1);
    size_t starter_idx = kNoStarter;
    uint8_t last_ccc   = 0;

    for (const char32_t ch : decomposed) {
        const uint8_t ccc = combiningClass(ch);
        if (starter_idx != kNoStarter && (last_ccc == 0 || last_ccc < ccc)) {
            const char32_t combined = composeCanonicalPair(composed[starter_idx], ch);
            if (combined != 0) {
                composed[starter_idx] = combined;
                continue;
            }
        }
        if (ccc == 0) {
            starter_idx = composed.size();
            last_ccc    = 0;
        } else {
            last_ccc = ccc;
        }
        composed.push_back(ch);
    }

    // 4. Zakodovani zpet do UTF-8 primo do SecretBytes presne velikosti (0 realokaci).
    size_t total_utf8_len = 0;
    for (const char32_t cp : composed) {
        total_utf8_len += utf8CodepointLength(cp);
    }
    crypto::SecretBytes utf8_out(total_utf8_len);
    std::span<uint8_t> dst = utf8_out.mutableView();
    size_t pos = 0;
    for (const char32_t cp : composed) {
        writeUtf8Codepoint(dst, pos, cp);
    }
    assert(pos == total_utf8_len);
    return utf8_out;
}

Result<std::vector<uint8_t>> exportAptotp(const std::vector<TotpEntry>& entries, std::string_view passphrase,
                                          const AptotpExportOptions& options) {
    if (!options.allow_small_mem_for_tests && options.kdf.mem_kib < kMinExportArgon2MemKib) {
        return makeError(ErrorCode::InvalidArgument, "aptotp: mem_kib must be at least 16384 KiB");
    }

    auto norm_pass = normalizePassphraseNfc(passphrase);
    if (!norm_pass.ok()) return norm_pass.error();
    if (countUtf8Codepoints(norm_pass.value().view()) < kMinExportPassphraseLen) {
        return makeError(ErrorCode::InvalidArgument, "aptotp: passphrase must be at least 12 Unicode characters");
    }

    auto cbor_res = encodeEntriesCbor(entries);
    if (!cbor_res.ok()) return cbor_res.error();
    const crypto::SecretBytes& cbor = cbor_res.value();

    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> nonce{};
    if (const Status st = crypto::randomBytes(salt); !st.ok()) return st;
    if (const Status st = crypto::randomBytes(nonce); !st.ok()) return st;

    auto key_res = argon2idDerive(norm_pass.value().view(), salt, options.kdf, crypto::kAeadKeySize);
    if (!key_res.ok()) return key_res.error();

    std::vector<uint8_t> header;
    header.reserve(kAptotpHeaderSize);
    header.insert(header.end(), std::begin(kAptotpMagic), std::end(kAptotpMagic));
    header.push_back(kKdfIdArgon2id);
    header.push_back(kAeadIdAes256Gcm);
    appendBe32(header, options.kdf.mem_kib);
    appendBe32(header, options.kdf.iterations);
    header.push_back(options.kdf.parallelism);
    header.push_back(options.pad_to_4k ? kAptotpFlagPadded : 0x00u);
    header.push_back(0x00u);
    header.push_back(0x00u);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), nonce.begin(), nonce.end());

    const size_t raw_len = 4 + cbor.size();
    size_t padded_len = raw_len;
    if (options.pad_to_4k) {
        padded_len = ((raw_len + kAptotpPaddingBlock - 1) / kAptotpPaddingBlock) * kAptotpPaddingBlock;
        if (padded_len == 0) padded_len = kAptotpPaddingBlock;
    }

    crypto::SecretBytes plaintext(padded_len);
    std::span<uint8_t> pt_dst = plaintext.mutableView();
    pt_dst[0] = static_cast<uint8_t>((cbor.size() >> 24) & 0xFFu);
    pt_dst[1] = static_cast<uint8_t>((cbor.size() >> 16) & 0xFFu);
    pt_dst[2] = static_cast<uint8_t>((cbor.size() >> 8) & 0xFFu);
    pt_dst[3] = static_cast<uint8_t>(cbor.size() & 0xFFu);
    if (!cbor.empty()) {
        std::memcpy(pt_dst.data() + 4, cbor.data(), cbor.size());
    }

    if (padded_len > raw_len) {
        if (const Status st = crypto::randomBytes(pt_dst.subspan(raw_len, padded_len - raw_len)); !st.ok()) {
            return st;
        }
    }

    auto ct = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), nonce, header, plaintext.view());
    if (!ct.ok()) return ct.error();

    std::vector<uint8_t> file;
    file.reserve(header.size() + ct.value().size());
    file.insert(file.end(), header.begin(), header.end());
    file.insert(file.end(), ct.value().begin(), ct.value().end());
    return file;
}

Result<std::vector<TotpEntry>> importAptotp(ByteView aptotp_bytes, std::string_view passphrase,
                                            const AptotpImportOptions& options) {
    auto norm_pass = normalizePassphraseNfc(passphrase);
    if (!norm_pass.ok()) return norm_pass.error();
    if (countUtf8Codepoints(norm_pass.value().view()) < kMinExportPassphraseLen) {
        return makeError(ErrorCode::InvalidArgument, "aptotp: passphrase must be at least 12 Unicode characters");
    }
    if (aptotp_bytes.size() < kAptotpHeaderSize + crypto::kAeadTagSize + 4) {
        return makeError(ErrorCode::Format, "aptotp: file too short");
    }

    const ByteView header = aptotp_bytes.subspan(0, kAptotpHeaderSize);
    if (std::memcmp(header.data(), kAptotpMagic, sizeof(kAptotpMagic)) != 0) {
        return makeError(ErrorCode::Format, "aptotp: invalid magic");
    }
    if (header[8] != kKdfIdArgon2id || header[9] != kAeadIdAes256Gcm) {
        return makeError(ErrorCode::Format, "aptotp: unsupported KDF or AEAD");
    }

    Argon2idParams params;
    params.mem_kib     = readBe32(header.subspan(10, 4));
    params.iterations  = readBe32(header.subspan(14, 4));
    params.parallelism = header[18];
    const uint8_t flags = header[19];
    if (header[20] != 0 || header[21] != 0 || (flags & ~kAptotpFlagPadded) != 0) {
        return makeError(ErrorCode::Format, "aptotp: invalid flags or reserved bytes");
    }
    if (params.parallelism == 0 || params.parallelism > options.max_parallelism ||
        params.mem_kib < 8u * params.parallelism || params.mem_kib > options.max_mem_kib ||
        params.iterations == 0 || params.iterations > options.max_iterations) {
        return makeError(ErrorCode::Format, "aptotp: KDF parameters out of allowed bounds");
    }

    const ByteView salt  = header.subspan(22, 16);
    const ByteView nonce = header.subspan(38, 12);
    const ByteView ct    = aptotp_bytes.subspan(kAptotpHeaderSize);

    auto key_res = argon2idDerive(norm_pass.value().view(), salt, params, crypto::kAeadKeySize);
    if (!key_res.ok()) return key_res.error();

    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), nonce, header, ct);
    if (!pt_res.ok()) return pt_res.error();

    const ByteView pt = pt_res.value().view();
    if (pt.size() < 4) {
        return makeError(ErrorCode::Format, "aptotp: truncated plaintext");
    }
    if ((flags & kAptotpFlagPadded) != 0 && (pt.size() % kAptotpPaddingBlock) != 0) {
        return makeError(ErrorCode::Format, "aptotp: unaligned padded plaintext");
    }

    const uint32_t cbor_len = readBe32(pt.subspan(0, 4));
    if (static_cast<size_t>(cbor_len) > pt.size() - 4) {
        return makeError(ErrorCode::Format, "aptotp: invalid payload length");
    }
    return decodeEntriesCbor(pt.subspan(4, cbor_len));
}

Result<TotpImportStats> mergeTotpEntries(TotpVault& vault, const std::vector<TotpEntry>& imported) {
    return vault.importEntries(imported);
}

// =================================================================================================
// Verejne API: Base45 (RFC 9285) a offline multi-QR export / import s Argon2id (M-13)
// =================================================================================================

std::string encodeBase45(ByteView data) {
    std::string out;
    out.reserve((data.size() / 2) * 3 + (data.size() % 2) * 2);

    size_t i = 0;
    while (i + 1 < data.size()) {
        const uint32_t x = (static_cast<uint32_t>(data[i]) << 8) | static_cast<uint32_t>(data[i + 1]);
        const uint32_t c = x % 45u;
        const uint32_t d = (x / 45u) % 45u;
        const uint32_t e = x / (45u * 45u);
        out.push_back(kBase45Alphabet[c]);
        out.push_back(kBase45Alphabet[d]);
        out.push_back(kBase45Alphabet[e]);
        i += 2;
    }
    if (i < data.size()) {
        const uint32_t x = data[i];
        out.push_back(kBase45Alphabet[x % 45u]);
        out.push_back(kBase45Alphabet[x / 45u]);
    }
    return out;
}

Result<std::vector<uint8_t>> decodeBase45(std::string_view encoded) {
    if ((encoded.size() % 3) == 1) {
        return makeError(ErrorCode::Format, "base45: invalid length");
    }

    std::vector<uint8_t> out;
    out.reserve((encoded.size() / 3) * 2 + (encoded.size() % 3 == 2 ? 1 : 0));

    size_t i = 0;
    while (i + 2 < encoded.size()) {
        const int c = base45CharVal(encoded[i]);
        const int d = base45CharVal(encoded[i + 1]);
        const int e = base45CharVal(encoded[i + 2]);
        if (c < 0 || d < 0 || e < 0) {
            return makeError(ErrorCode::Format, "base45: invalid character");
        }
        const uint32_t x = static_cast<uint32_t>(c) + static_cast<uint32_t>(d) * 45u +
                           static_cast<uint32_t>(e) * 2025u;
        if (x > 65535u) {
            return makeError(ErrorCode::Format, "base45: overflow in triplet");
        }
        out.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(x & 0xFFu));
        i += 3;
    }
    if (i < encoded.size()) {
        const int c = base45CharVal(encoded[i]);
        const int d = base45CharVal(encoded[i + 1]);
        if (c < 0 || d < 0) {
            return makeError(ErrorCode::Format, "base45: invalid character");
        }
        const uint32_t x = static_cast<uint32_t>(c) + static_cast<uint32_t>(d) * 45u;
        if (x > 255u) {
            return makeError(ErrorCode::Format, "base45: overflow in pair");
        }
        out.push_back(static_cast<uint8_t>(x));
    }
    return out;
}

Result<MultiQrExport> exportMultiQr(const std::vector<TotpEntry>& entries, std::string_view pin6,
                                    size_t max_chunk_bytes) {
    MultiQrExportOptions opts;
    opts.max_chunk_bytes = max_chunk_bytes;
    return exportMultiQr(entries, pin6, opts);
}

Result<MultiQrExport> exportMultiQr(const std::vector<TotpEntry>& entries, std::string_view pin6,
                                    const MultiQrExportOptions& options) {
    if (entries.empty() || entries.size() > kMaxMultiQrAccounts) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: entries count must be 1..50");
    }
    if (!isValidPin6(pin6)) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: pin must be exactly 6 digits");
    }
    if (options.max_chunk_bytes < 16 || options.max_chunk_bytes > 2048) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: invalid max_chunk_bytes");
    }

    Argon2idParams kdf = options.kdf;
    if (options.allow_fast_kdf_for_tests &&
        kdf.mem_kib == kDefaultMultiQrArgon2MemKib &&
        kdf.iterations == kDefaultArgon2Iterations &&
        kdf.parallelism == kDefaultArgon2Parallelism) {
        kdf.mem_kib     = 64;
        kdf.iterations  = 2;
        kdf.parallelism = 1;
    }

    if (kdf.parallelism == 0 || kdf.parallelism > 4 ||
        kdf.iterations == 0 || kdf.iterations > 16 ||
        kdf.mem_kib < 8u * static_cast<uint32_t>(kdf.parallelism) || kdf.mem_kib > 262144u) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: Argon2id parameters out of allowed bounds");
    }
    if (!options.allow_fast_kdf_for_tests && (kdf.mem_kib < kMinExportArgon2MemKib || kdf.iterations < 2)) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: Argon2id mem_kib must be >= 16384 and iterations >= 2");
    }

    auto cbor_res = encodeEntriesCbor(entries);
    if (!cbor_res.ok()) return cbor_res.error();
    const crypto::SecretBytes& cbor = cbor_res.value();
    if (cbor.size() > kMaxMultiQrPayloadBytes) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: payload exceeds 64 KiB limit");
    }

    MultiQrExport out;
    if (const Status st = crypto::randomBytes(out.transfer_id); !st.ok()) return st;

    auto qr_key_res = crypto::randomSecret(crypto::kAeadKeySize);
    if (!qr_key_res.ok()) return qr_key_res.error();
    out.qr_key = std::move(qr_key_res.value());

    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, crypto::kAeadNonceSize> nonce{};
    if (const Status st = crypto::randomBytes(salt); !st.ok()) return st;
    if (const Status st = crypto::randomBytes(nonce); !st.ok()) return st;

    std::vector<uint8_t> kdf_prefix;
    kdf_prefix.reserve(kMultiQrBlobKdfPrefixSize);
    appendBe32(kdf_prefix, kdf.mem_kib);
    appendBe32(kdf_prefix, kdf.iterations);
    kdf_prefix.push_back(kdf.parallelism);
    kdf_prefix.push_back(options.allow_fast_kdf_for_tests ? kMultiQrKdfFlagFastTest : 0x00u);
    kdf_prefix.insert(kdf_prefix.end(), salt.begin(), salt.end());
    assert(kdf_prefix.size() == kMultiQrBlobKdfPrefixSize);

    auto k_final = deriveMultiQrArgon2Key(out.qr_key.view(), out.transfer_id, pin6, salt, kdf);
    if (!k_final.ok()) return k_final.error();

    const auto aad = buildMultiQrAad(out.transfer_id, kdf_prefix);
    auto ct_res = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, k_final.value().view(), nonce, aad, cbor.view());
    if (!ct_res.ok()) return ct_res.error();

    std::vector<uint8_t> encrypted_blob;
    encrypted_blob.reserve(kdf_prefix.size() + nonce.size() + ct_res.value().size());
    encrypted_blob.insert(encrypted_blob.end(), kdf_prefix.begin(), kdf_prefix.end());
    encrypted_blob.insert(encrypted_blob.end(), nonce.begin(), nonce.end());
    encrypted_blob.insert(encrypted_blob.end(), ct_res.value().begin(), ct_res.value().end());

    const size_t frame_count = (encrypted_blob.size() + options.max_chunk_bytes - 1) / options.max_chunk_bytes;
    if (frame_count == 0 || frame_count > kMaxMultiQrFrames) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: too many QR frames");
    }

    out.qr_frames.reserve(frame_count);
    for (size_t idx = 0; idx < frame_count; ++idx) {
        const size_t   off = idx * options.max_chunk_bytes;
        const size_t   len = std::min(options.max_chunk_bytes, encrypted_blob.size() - off);
        const ByteView chunk(encrypted_blob.data() + off, len);

        std::vector<uint8_t> frame;
        frame.reserve(kMultiQrHeaderSize + len);
        frame.insert(frame.end(), std::begin(kMultiQrMagic), std::end(kMultiQrMagic));
        frame.insert(frame.end(), out.transfer_id.begin(), out.transfer_id.end());
        appendBe16(frame, static_cast<uint16_t>(idx));
        appendBe16(frame, static_cast<uint16_t>(frame_count));
        frame.push_back(kMultiQrFlagArgon2id);
        const uint16_t crc = computeCrc16Ccitt(ByteView(frame.data(), 16), chunk);
        appendBe16(frame, crc);
        frame.insert(frame.end(), chunk.begin(), chunk.end());

        out.qr_frames.push_back(encodeBase45(frame));
    }
    return out;
}

Status MultiQrAssembler::addFrame(std::string_view base45_frame) {
    if (base45_frame.size() > kMaxMultiQrFrameChars) {
        return makeError(ErrorCode::Format, "totp_qr: base45 frame exceeds 8192 characters");
    }
    auto raw_res = decodeBase45(base45_frame);
    if (!raw_res.ok()) return raw_res.error();
    const auto& raw = raw_res.value();

    if (raw.size() <= kMultiQrHeaderSize) {
        return makeError(ErrorCode::Format, "totp_qr: frame too short");
    }
    if (std::memcmp(raw.data(), kMultiQrMagic, sizeof(kMultiQrMagic)) != 0) {
        return makeError(ErrorCode::Format, "totp_qr: invalid AQ1 magic");
    }

    TransferId tid{};
    std::memcpy(tid.data(), raw.data() + 3, 8);
    const uint16_t frame_idx   = readBe16(ByteView(raw.data() + 11, 2));
    const uint16_t frame_count = readBe16(ByteView(raw.data() + 13, 2));
    const uint8_t  flags       = raw[15];
    const uint16_t parsed_crc  = readBe16(ByteView(raw.data() + 16, 2));
    const ByteView payload(raw.data() + kMultiQrHeaderSize, raw.size() - kMultiQrHeaderSize);

    if (frame_count == 0 || frame_count > kMaxMultiQrFrames || frame_idx >= frame_count ||
        flags != kMultiQrFlagArgon2id) {
        return makeError(ErrorCode::Format, "totp_qr: invalid frame header fields or unsupported KDF version");
    }

    const uint16_t expected_crc = computeCrc16Ccitt(ByteView(raw.data(), 16), payload);
    if (parsed_crc != expected_crc) {
        return makeError(ErrorCode::Format, "totp_qr: CRC-16 mismatch");
    }

    if (!has_header_) {
        has_header_  = true;
        transfer_id_ = tid;
        frame_count_ = frame_count;
        flags_       = flags;
    } else {
        if (tid != transfer_id_ || frame_count != frame_count_ || flags != flags_) {
            return makeError(ErrorCode::Format, "totp_qr: mismatched transfer_id or frame_count");
        }
    }

    auto it = chunks_.find(frame_idx);
    if (it != chunks_.end()) {
        if (it->second.size() != payload.size() ||
            std::memcmp(it->second.data(), payload.data(), payload.size()) != 0) {
            return makeError(ErrorCode::Format, "totp_qr: conflicting duplicate frame");
        }
        return okStatus();
    }

    const size_t kMaxTotalEncBytes =
        kMultiQrBlobKdfPrefixSize + kMaxMultiQrPayloadBytes + crypto::kAeadNonceSize + crypto::kAeadTagSize;
    if (payload.size() > kMaxTotalEncBytes) {
        return makeError(ErrorCode::Format, "totp_qr: single frame payload exceeds limit");
    }
    size_t current_total = 0;
    for (const auto& kv : chunks_) {
        current_total += kv.second.size();
    }
    if (current_total + payload.size() > kMaxTotalEncBytes) {
        return makeError(ErrorCode::Format, "totp_qr: cumulative frame bytes exceed limit");
    }

    chunks_.emplace(frame_idx, std::vector<uint8_t>(payload.begin(), payload.end()));
    return okStatus();
}

bool MultiQrAssembler::isComplete() const noexcept {
    return has_header_ && frame_count_ > 0 && chunks_.size() == frame_count_;
}

Result<std::vector<TotpEntry>> MultiQrAssembler::finalize(ByteView qr_key, std::string_view pin6) const {
    return finalize(qr_key, pin6, MultiQrImportOptions{});
}

Result<std::vector<TotpEntry>> MultiQrAssembler::finalize(ByteView qr_key, std::string_view pin6,
                                                          const MultiQrImportOptions& options) const {
    if (!isComplete()) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: incomplete frame set");
    }
    if (qr_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: qr_key must be 32 bytes");
    }
    if (!isValidPin6(pin6)) {
        return makeError(ErrorCode::InvalidArgument, "totp_qr: pin must be exactly 6 digits");
    }

    const size_t kMaxTotalEncBytes =
        kMultiQrBlobKdfPrefixSize + kMaxMultiQrPayloadBytes + crypto::kAeadNonceSize + crypto::kAeadTagSize;
    std::vector<uint8_t> encrypted_blob;
    for (uint16_t idx = 0; idx < frame_count_; ++idx) {
        const auto it = chunks_.find(idx);
        if (it == chunks_.end()) {
            return makeError(ErrorCode::Format, "totp_qr: missing frame index");
        }
        if (encrypted_blob.size() + it->second.size() > kMaxTotalEncBytes) {
            return makeError(ErrorCode::Format, "totp_qr: assembled payload exceeds limit");
        }
        encrypted_blob.insert(encrypted_blob.end(), it->second.begin(), it->second.end());
    }

    constexpr size_t kMinBlobSize = kMultiQrBlobKdfPrefixSize + crypto::kAeadNonceSize + crypto::kAeadTagSize;
    if (encrypted_blob.size() < kMinBlobSize) {
        return makeError(ErrorCode::Format, "totp_qr: encrypted payload too short");
    }

    const ByteView kdf_prefix(encrypted_blob.data(), kMultiQrBlobKdfPrefixSize);
    Argon2idParams params;
    params.mem_kib           = readBe32(kdf_prefix.subspan(0, 4));
    params.iterations        = readBe32(kdf_prefix.subspan(4, 4));
    params.parallelism       = kdf_prefix[8];
    const uint8_t kdf_flags  = kdf_prefix[9];
    const ByteView salt      = kdf_prefix.subspan(10, 16);

    if ((kdf_flags & ~kMultiQrKdfFlagFastTest) != 0) {
        return makeError(ErrorCode::Format, "totp_qr: unknown KDF flags");
    }
    if (params.parallelism == 0 || params.parallelism > options.max_parallelism ||
        params.mem_kib < 8u * static_cast<uint32_t>(params.parallelism) || params.mem_kib > options.max_mem_kib ||
        params.iterations == 0 || params.iterations > options.max_iterations) {
        return makeError(ErrorCode::Format, "totp_qr: KDF parameters out of allowed bounds");
    }
    if (!options.allow_fast_kdf_for_tests &&
        ((kdf_flags & kMultiQrKdfFlagFastTest) != 0 || params.mem_kib < kMinExportArgon2MemKib || params.iterations < 2)) {
        return makeError(ErrorCode::Format, "totp_qr: weak test KDF parameters rejected in production");
    }

    auto k_final = deriveMultiQrArgon2Key(qr_key, transfer_id_, pin6, salt, params);
    if (!k_final.ok()) return k_final.error();

    const ByteView nonce(encrypted_blob.data() + kMultiQrBlobKdfPrefixSize, crypto::kAeadNonceSize);
    const ByteView ct(encrypted_blob.data() + kMultiQrBlobKdfPrefixSize + crypto::kAeadNonceSize,
                      encrypted_blob.size() - kMultiQrBlobKdfPrefixSize - crypto::kAeadNonceSize);
    const auto aad = buildMultiQrAad(transfer_id_, kdf_prefix);

    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, k_final.value().view(), nonce, aad, ct);
    if (!pt_res.ok()) return pt_res.error();

    return decodeEntriesCbor(pt_res.value().view());
}

}  // namespace apchat::totp
