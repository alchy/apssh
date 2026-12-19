// @component apchat_totp
// @purpose   Implementace RFC 6238 TOTP (HMAC-SHA1/256/512), Base32, otpauth:// parseru a sifrovaneho trezoru TotpVault.
// @depends   core, crypto, io
// @thread    any
#include <apchat/totp/totp.h>

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>
#include <ithaca/io/private_file.h>

#include <mbedtls/md.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <limits>

namespace apchat::totp {
namespace {

constexpr uint8_t kVaultMagic[8] = {'A', 'P', 'T', 'V', '3', 0, 0, 0};

void appendBe16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void appendBe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void appendBe64(std::vector<uint8_t>& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((v >> shift) & 0xFF));
    }
}

uint16_t readBe16(ByteView s) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(s[0]) << 8) | static_cast<uint16_t>(s[1]));
}

uint32_t readBe32(ByteView s) noexcept {
    return (static_cast<uint32_t>(s[0]) << 24) | (static_cast<uint32_t>(s[1]) << 16) |
           (static_cast<uint32_t>(s[2]) << 8) | static_cast<uint32_t>(s[3]);
}

uint64_t readBe64(ByteView s) noexcept {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v = (v << 8) | s[i];
    return v;
}

bool isValidPin(std::string_view pin) noexcept {
    if (pin.size() < kMinPinDigits || pin.size() > kMaxPinDigits) return false;
    for (const char ch : pin) {
        if (ch < '0' || ch > '9') return false;
    }
    return true;
}

bool isSafeLabelText(std::string_view s) noexcept {
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

int hexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

Result<std::string> percentDecode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%') {
            if (i + 2 >= input.size()) return makeError(ErrorCode::Format, "otpauth: truncated percent escape");
            const int hi = hexVal(input[i + 1]);
            const int lo = hexVal(input[i + 2]);
            if (hi < 0 || lo < 0) return makeError(ErrorCode::Format, "otpauth: invalid percent escape");
            const uint8_t b = static_cast<uint8_t>((hi << 4) | lo);
            if (b < 0x20 || b == 0x7F) return makeError(ErrorCode::Format, "otpauth: control char in URI");
            out.push_back(static_cast<char>(b));
            i += 2;
        } else {
            const auto c = static_cast<unsigned char>(input[i]);
            if (c < 0x20 || c == 0x7F) return makeError(ErrorCode::Format, "otpauth: control char in URI");
            out.push_back(input[i]);
        }
    }
    return out;
}

std::string percentEncode(std::string_view input) {
    static constexpr char kHexUpper[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(input.size() * 3 / 2 + 4);
    for (const char ch : input) {
        const auto c = static_cast<unsigned char>(ch);
        const bool unreserved =
            (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~';
        if (unreserved) {
            out.push_back(ch);
        } else {
            out.push_back('%');
            out.push_back(kHexUpper[(c >> 4) & 0x0Fu]);
            out.push_back(kHexUpper[c & 0x0Fu]);
        }
    }
    return out;
}

std::string toUpperAscii(std::string_view s) {
    std::string out(s);
    for (char& ch : out) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    return out;
}

// PBKDF2-HMAC-SHA256 pro odvozeni 32 B klice ze zalozniho PINu (RFC 2898, 1 blok = 32 B).
Result<crypto::SecretBytes> derivePinKey(std::string_view pin, ByteView salt, uint32_t iterations) {
    if (iterations < kMinPinKdfIterations) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: kdf iterations too low");
    }
    const ByteView pin_bytes(reinterpret_cast<const uint8_t*>(pin.data()), pin.size());
    std::vector<uint8_t> salt_block(salt.begin(), salt.end());
    appendBe32(salt_block, 1);

    auto u_res = crypto::hmacSha256(pin_bytes, salt_block);
    if (!u_res.ok()) return u_res.error();

    crypto::Sha256Digest u = u_res.value();
    crypto::Sha256Digest acc = u;

    for (uint32_t iter = 1; iter < iterations; ++iter) {
        auto next = crypto::hmacSha256(pin_bytes, u);
        if (!next.ok()) {
            crypto::secureZero(u.data(), u.size());
            crypto::secureZero(acc.data(), acc.size());
            return next.error();
        }
        u = next.value();
        for (size_t i = 0; i < acc.size(); ++i) acc[i] ^= u[i];
    }

    crypto::SecretBytes key(acc);
    crypto::secureZero(u.data(), u.size());
    crypto::secureZero(acc.data(), acc.size());
    return key;
}

Result<std::vector<uint8_t>> readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) return makeError(ErrorCode::NotFound, "TotpVault: vault file not found");
    const std::streamsize size = in.tellg();
    if (size < 0 || size > 16 * 1024 * 1024) return makeError(ErrorCode::Format, "TotpVault: invalid file size");
    in.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(size));
    if (size > 0 && !in.read(reinterpret_cast<char*>(buf.data()), size)) {
        return makeError(ErrorCode::Io, "TotpVault: read failed");
    }
    return buf;
}

struct ParsedVaultFile {
    uint8_t                mode = 0;
    uint32_t               kdf_iterations = kDefaultPinKdfIterations;
    uint32_t               failed_attempts = 0;
    uint64_t               lockout_until_ms = 0;
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> nonce{};
    std::vector<uint8_t>   wrapped_key;
    std::vector<uint8_t>   backoff_wrapped_key;
    crypto::Sha256Digest   backoff_mac{};
    std::vector<uint8_t>   ciphertext;
};

std::vector<uint8_t> buildVaultAad(uint8_t mode, uint32_t kdf_iterations, ByteView salt,
                                   ByteView nonce, ByteView wrapped_key, ByteView backoff_wrapped_key) {
    std::vector<uint8_t> aad;
    aad.reserve(8 + 1 + 4 + 16 + 12 + 2 + wrapped_key.size() + 2 + backoff_wrapped_key.size());
    aad.insert(aad.end(), std::begin(kVaultMagic), std::end(kVaultMagic));
    aad.push_back(mode);
    appendBe32(aad, kdf_iterations);
    aad.insert(aad.end(), salt.begin(), salt.end());
    aad.insert(aad.end(), nonce.begin(), nonce.end());
    appendBe16(aad, static_cast<uint16_t>(wrapped_key.size()));
    aad.insert(aad.end(), wrapped_key.begin(), wrapped_key.end());
    appendBe16(aad, static_cast<uint16_t>(backoff_wrapped_key.size()));
    aad.insert(aad.end(), backoff_wrapped_key.begin(), backoff_wrapped_key.end());
    return aad;
}

Result<crypto::Sha256Digest> computeBackoffMac(const ParsedVaultFile& f, VaultKeyPort* backoff_port) {
    auto ct_hash = crypto::sha256(f.ciphertext);
    if (!ct_hash.ok()) return ct_hash.error();

    std::vector<uint8_t> msg;
    msg.reserve(8 + 1 + 4 + 4 + 8 + 16 + 12 + 2 + f.wrapped_key.size() + 2 + f.backoff_wrapped_key.size() + 32);
    msg.insert(msg.end(), std::begin(kVaultMagic), std::end(kVaultMagic));
    msg.push_back(f.mode);
    appendBe32(msg, f.kdf_iterations);
    appendBe32(msg, f.failed_attempts);
    appendBe64(msg, f.lockout_until_ms);
    msg.insert(msg.end(), f.salt.begin(), f.salt.end());
    msg.insert(msg.end(), f.nonce.begin(), f.nonce.end());
    appendBe16(msg, static_cast<uint16_t>(f.wrapped_key.size()));
    msg.insert(msg.end(), f.wrapped_key.begin(), f.wrapped_key.end());
    appendBe16(msg, static_cast<uint16_t>(f.backoff_wrapped_key.size()));
    msg.insert(msg.end(), f.backoff_wrapped_key.begin(), f.backoff_wrapped_key.end());
    msg.insert(msg.end(), ct_hash.value().begin(), ct_hash.value().end());

    if (!f.backoff_wrapped_key.empty()) {
        if (backoff_port == nullptr) {
            return makeError(ErrorCode::VerificationFailed, "TotpVault: backoff_key_port required for HW backoff MAC");
        }
        auto mac_key = backoff_port->unwrapKey(f.backoff_wrapped_key);
        if (!mac_key.ok()) return makeError(ErrorCode::VerificationFailed, "TotpVault: failed to unwrap backoff key");
        return crypto::hmacSha256(mac_key.value().view(), msg);
    }

    // Bez HW portu: dedikovany integrity MAC s domenovym klicem vazanym na salt a ciphertext.
    static constexpr uint8_t kDomain[] = {'a','p','c','h','a','t','-','t','o','t','p','-','b','a','c','k','o','f','f','\0'};
    std::vector<uint8_t> key_in(std::begin(kDomain), std::end(kDomain));
    key_in.insert(key_in.end(), f.salt.begin(), f.salt.end());
    key_in.insert(key_in.end(), ct_hash.value().begin(), ct_hash.value().end());
    auto derived_key = crypto::sha256(key_in);
    if (!derived_key.ok()) return derived_key.error();
    return crypto::hmacSha256(derived_key.value(), msg);
}

std::vector<uint8_t> encodeVaultFile(const ParsedVaultFile& f) {
    std::vector<uint8_t> out;
    out.reserve(8 + 1 + 4 + 4 + 8 + 16 + 12 + 2 + f.wrapped_key.size() + 2 + f.backoff_wrapped_key.size() + 32 + 4 + f.ciphertext.size());
    out.insert(out.end(), std::begin(kVaultMagic), std::end(kVaultMagic));
    out.push_back(f.mode);
    appendBe32(out, f.kdf_iterations);
    appendBe32(out, f.failed_attempts);
    appendBe64(out, f.lockout_until_ms);
    out.insert(out.end(), f.salt.begin(), f.salt.end());
    out.insert(out.end(), f.nonce.begin(), f.nonce.end());
    appendBe16(out, static_cast<uint16_t>(f.wrapped_key.size()));
    out.insert(out.end(), f.wrapped_key.begin(), f.wrapped_key.end());
    appendBe16(out, static_cast<uint16_t>(f.backoff_wrapped_key.size()));
    out.insert(out.end(), f.backoff_wrapped_key.begin(), f.backoff_wrapped_key.end());
    out.insert(out.end(), f.backoff_mac.begin(), f.backoff_mac.end());
    appendBe32(out, static_cast<uint32_t>(f.ciphertext.size()));
    out.insert(out.end(), f.ciphertext.begin(), f.ciphertext.end());
    return out;
}

Result<ParsedVaultFile> parseVaultFile(ByteView data) {
    constexpr size_t kMinHeader = 8 + 1 + 4 + 4 + 8 + 16 + 12 + 2 + 2 + 32 + 4;
    if (data.size() < kMinHeader || std::memcmp(data.data(), kVaultMagic, 8) != 0) {
        return makeError(ErrorCode::Format, "TotpVault: invalid vault header");
    }
    ParsedVaultFile f;
    size_t pos = 8;
    f.mode = data[pos++];
    f.kdf_iterations = readBe32(data.subspan(pos, 4));
    pos += 4;
    f.failed_attempts = readBe32(data.subspan(pos, 4));
    pos += 4;
    f.lockout_until_ms = readBe64(data.subspan(pos, 8));
    pos += 8;
    std::memcpy(f.salt.data(), data.data() + pos, 16);
    pos += 16;
    std::memcpy(f.nonce.data(), data.data() + pos, 12);
    pos += 12;

    const uint16_t wk_len = readBe16(data.subspan(pos, 2));
    pos += 2;
    if (data.size() - pos < static_cast<size_t>(wk_len) + 2 + 32 + 4) {
        return makeError(ErrorCode::Format, "TotpVault: truncated wrapped_key");
    }
    f.wrapped_key.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                         data.begin() + static_cast<std::ptrdiff_t>(pos + wk_len));
    pos += wk_len;

    const uint16_t bwk_len = readBe16(data.subspan(pos, 2));
    pos += 2;
    if (data.size() - pos < static_cast<size_t>(bwk_len) + 32 + 4) {
        return makeError(ErrorCode::Format, "TotpVault: truncated backoff_wrapped_key");
    }
    f.backoff_wrapped_key.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                                 data.begin() + static_cast<std::ptrdiff_t>(pos + bwk_len));
    pos += bwk_len;

    std::memcpy(f.backoff_mac.data(), data.data() + pos, 32);
    pos += 32;

    const uint32_t ct_len = readBe32(data.subspan(pos, 4));
    pos += 4;
    if (ct_len < crypto::kAeadTagSize || data.size() - pos != ct_len) {
        return makeError(ErrorCode::Format, "TotpVault: truncated ciphertext");
    }
    f.ciphertext.assign(data.begin() + static_cast<std::ptrdiff_t>(pos), data.end());
    return f;
}

std::vector<uint8_t> serializeEntries(const std::vector<TotpEntry>& entries) {
    std::vector<uint8_t> out;
    appendBe32(out, static_cast<uint32_t>(entries.size()));
    for (const auto& e : entries) {
        out.insert(out.end(), e.id.begin(), e.id.end());
        appendBe16(out, static_cast<uint16_t>(e.issuer.size()));
        out.insert(out.end(), e.issuer.begin(), e.issuer.end());
        appendBe16(out, static_cast<uint16_t>(e.account.size()));
        out.insert(out.end(), e.account.begin(), e.account.end());
        out.push_back(static_cast<uint8_t>(e.algorithm));
        out.push_back(e.digits);
        appendBe32(out, e.period);
        appendBe16(out, static_cast<uint16_t>(e.secret.size()));
        out.insert(out.end(), e.secret.view().begin(), e.secret.view().end());
    }
    return out;
}

Result<std::vector<TotpEntry>> deserializeEntries(ByteView data) {
    if (data.size() < 4) return makeError(ErrorCode::Format, "TotpVault: invalid plaintext");
    size_t pos = 0;
    const uint32_t count = readBe32(data.subspan(pos, 4));
    pos += 4;
    if (count > 1024) return makeError(ErrorCode::Format, "TotpVault: too many entries");

    std::vector<TotpEntry> entries;
    entries.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (data.size() - pos < 16 + 2) return makeError(ErrorCode::Format, "TotpVault: truncated entry");
        TotpEntry e;
        std::memcpy(e.id.data(), data.data() + pos, 16);
        pos += 16;

        const uint16_t issuer_len = readBe16(data.subspan(pos, 2));
        pos += 2;
        if (data.size() - pos < static_cast<size_t>(issuer_len) + 2) return makeError(ErrorCode::Format, "TotpVault: truncated issuer");
        e.issuer.assign(reinterpret_cast<const char*>(data.data() + pos), issuer_len);
        pos += issuer_len;

        const uint16_t account_len = readBe16(data.subspan(pos, 2));
        pos += 2;
        if (data.size() - pos < static_cast<size_t>(account_len) + 1 + 1 + 4 + 2) {
            return makeError(ErrorCode::Format, "TotpVault: truncated account");
        }
        e.account.assign(reinterpret_cast<const char*>(data.data() + pos), account_len);
        pos += account_len;

        const uint8_t alg = data[pos++];
        if (alg > 2) return makeError(ErrorCode::Format, "TotpVault: invalid algorithm");
        e.algorithm = static_cast<TotpAlgorithm>(alg);
        e.digits = data[pos++];
        e.period = readBe32(data.subspan(pos, 4));
        pos += 4;

        const uint16_t sec_len = readBe16(data.subspan(pos, 2));
        pos += 2;
        if (sec_len == 0 || data.size() - pos < sec_len) return makeError(ErrorCode::Format, "TotpVault: truncated secret");
        e.secret = crypto::SecretBytes(data.subspan(pos, sec_len));
        pos += sec_len;

        entries.push_back(std::move(e));
    }
    if (pos != data.size()) return makeError(ErrorCode::Format, "TotpVault: trailing bytes in plaintext");
    return entries;
}

}  // namespace

const char* totpAlgorithmName(TotpAlgorithm alg) noexcept {
    switch (alg) {
        case TotpAlgorithm::Sha1:   return "SHA1";
        case TotpAlgorithm::Sha256: return "SHA256";
        case TotpAlgorithm::Sha512: return "SHA512";
    }
    return "SHA1";
}

Result<crypto::SecretBytes> decodeBase32Secret(std::string_view encoded) {
    std::vector<uint8_t> decoded;
    decoded.reserve((encoded.size() * 5) / 8 + 1);

    uint32_t buffer = 0;
    int bits_left = 0;
    bool seen_padding = false;

    for (const char ch : encoded) {
        if (ch == ' ' || ch == '-' || ch == '\t') continue;
        if (ch == '=') {
            seen_padding = true;
            continue;
        }
        if (seen_padding) {
            crypto::secureZero(decoded.data(), decoded.size());
            return makeError(ErrorCode::Format, "decodeBase32Secret: data after padding");
        }
        int val = -1;
        if (ch >= 'A' && ch <= 'Z') val = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') val = ch - 'a';
        else if (ch >= '2' && ch <= '7') val = 26 + (ch - '2');
        if (val < 0) {
            crypto::secureZero(decoded.data(), decoded.size());
            return makeError(ErrorCode::Format, "decodeBase32Secret: invalid Base32 character");
        }
        buffer = (buffer << 5) | static_cast<uint32_t>(val);
        bits_left += 5;
        if (bits_left >= 8) {
            bits_left -= 8;
            decoded.push_back(static_cast<uint8_t>((buffer >> bits_left) & 0xFF));
        }
    }

    if (decoded.empty()) {
        return makeError(ErrorCode::InvalidArgument, "decodeBase32Secret: empty secret");
    }
    crypto::SecretBytes secret(decoded);
    crypto::secureZero(decoded.data(), decoded.size());
    return secret;
}

std::string encodeBase32Secret(ByteView secret) {
    static constexpr char kBase32Alpha[33] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    if (secret.empty()) return {};

    std::string out;
    out.reserve(((secret.size() * 8) + 4) / 5);

    uint32_t buffer = 0;
    int bits_left = 0;
    for (const uint8_t b : secret) {
        buffer = (buffer << 8) | b;
        bits_left += 8;
        while (bits_left >= 5) {
            bits_left -= 5;
            out.push_back(kBase32Alpha[(buffer >> bits_left) & 0x1Fu]);
        }
    }
    if (bits_left > 0) {
        out.push_back(kBase32Alpha[(buffer << (5 - bits_left)) & 0x1Fu]);
    }
    buffer = 0;
    return out;
}

// Minimalni FIPS 180-4 SHA-1 + RFC 2104 HMAC-SHA1 vyhradne pro RFC 6238 TOTP.
// mbedTLS v ithaca-lib ma SHA-1 zamerne vypnuty kvuli TLS bezpecnosti.
std::array<uint8_t, 20> sha1Compute(ByteView data) noexcept {
    uint32_t h0 = 0x67452301u;
    uint32_t h1 = 0xEFCDAB89u;
    uint32_t h2 = 0x98BADCFEu;
    uint32_t h3 = 0x10325476u;
    uint32_t h4 = 0xC3D2E1F0u;

    auto rotl = [](uint32_t v, unsigned n) noexcept -> uint32_t {
        return (v << n) | (v >> (32u - n));
    };

    const uint64_t bit_len = static_cast<uint64_t>(data.size()) * 8ull;
    const size_t padded_len = ((data.size() + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(padded_len, 0);
    if (!data.empty()) std::memcpy(msg.data(), data.data(), data.size());
    msg[data.size()] = 0x80;
    for (int i = 0; i < 8; ++i) {
        msg[padded_len - 8 + static_cast<size_t>(i)] = static_cast<uint8_t>(bit_len >> ((7 - i) * 8));
    }

    uint32_t w[80]{};
    for (size_t chunk = 0; chunk < padded_len; chunk += 64) {
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[chunk + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(msg[chunk + i * 4 + 3]);
        }
        for (size_t i = 16; i < 80; ++i) {
            w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (size_t i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6u; }
            const uint32_t temp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    crypto::secureZero(w, sizeof(w));
    crypto::secureZero(msg.data(), msg.size());

    std::array<uint8_t, 20> out{};
    const uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (size_t i = 0; i < 5; ++i) {
        out[i * 4]     = static_cast<uint8_t>((hs[i] >> 24) & 0xFF);
        out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xFF);
        out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xFF);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xFF);
    }
    return out;
}

std::array<uint8_t, 20> hmacSha1Compute(ByteView key, ByteView data) {
    uint8_t k_block[64]{};
    if (key.size() > 64) {
        auto hk = sha1Compute(key);
        std::memcpy(k_block, hk.data(), hk.size());
        crypto::secureZero(hk.data(), hk.size());
    } else if (!key.empty()) {
        std::memcpy(k_block, key.data(), key.size());
    }

    std::vector<uint8_t> inner(64 + data.size());
    for (size_t i = 0; i < 64; ++i) inner[i] = k_block[i] ^ 0x36u;
    if (!data.empty()) std::memcpy(inner.data() + 64, data.data(), data.size());
    auto inner_hash = sha1Compute(inner);
    crypto::secureZero(inner.data(), inner.size());

    uint8_t outer[64 + 20]{};
    for (size_t i = 0; i < 64; ++i) outer[i] = k_block[i] ^ 0x5Cu;
    std::memcpy(outer + 64, inner_hash.data(), 20);
    crypto::secureZero(inner_hash.data(), inner_hash.size());
    const auto res = sha1Compute(outer);
    crypto::secureZero(k_block, sizeof(k_block));
    crypto::secureZero(outer, sizeof(outer));
    return res;
}

Result<std::string> generateTotpRaw(ByteView secret, TotpAlgorithm algorithm, uint8_t digits,
                                    uint32_t period, uint64_t unix_time_sec) {
    if (secret.empty()) return makeError(ErrorCode::InvalidArgument, "generateTotp: empty secret");
    if (digits < 6 || digits > 8) return makeError(ErrorCode::InvalidArgument, "generateTotp: digits must be 6..8");
    if (period != 30 && period != 60) return makeError(ErrorCode::InvalidArgument, "generateTotp: period must be 30 or 60");

    const uint64_t counter = unix_time_sec / period;
    uint8_t counter_be[8]{};
    for (int i = 7; i >= 0; --i) {
        counter_be[i] = static_cast<uint8_t>(counter >> ((7 - i) * 8));
    }

    uint8_t mac[64]{};
    size_t digest_len = 20;

    if (algorithm == TotpAlgorithm::Sha1) {
        const auto h = hmacSha1Compute(secret, counter_be);
        std::memcpy(mac, h.data(), h.size());
        digest_len = 20;
    } else {
        const mbedtls_md_type_t md_type = (algorithm == TotpAlgorithm::Sha256) ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA512;
        digest_len = (algorithm == TotpAlgorithm::Sha256) ? 32 : 64;
        const mbedtls_md_info_t* info = mbedtls_md_info_from_type(md_type);
        if (info == nullptr) return makeError(ErrorCode::Internal, "generateTotp: unsupported MD algorithm");
        const int rc = mbedtls_md_hmac(info, secret.data(), secret.size(), counter_be, sizeof(counter_be), mac);
        if (rc != 0) {
            crypto::secureZero(mac, sizeof(mac));
            return makeError(ErrorCode::Internal, "generateTotp: HMAC failed");
        }
    }

    const size_t offset = static_cast<size_t>(mac[digest_len - 1] & 0x0F);
    const uint32_t bin_code =
        ((static_cast<uint32_t>(mac[offset]) & 0x7Fu) << 24) |
        (static_cast<uint32_t>(mac[offset + 1]) << 16) |
        (static_cast<uint32_t>(mac[offset + 2]) << 8) |
        static_cast<uint32_t>(mac[offset + 3]);
    crypto::secureZero(mac, sizeof(mac));

    uint32_t mod = 1;
    for (uint8_t i = 0; i < digits; ++i) mod *= 10;
    const uint32_t otp = bin_code % mod;

    std::string code(digits, '0');
    uint32_t v = otp;
    for (int i = static_cast<int>(digits) - 1; i >= 0; --i) {
        code[static_cast<size_t>(i)] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    return code;
}

Result<std::string> generateTotp(const TotpEntry& entry, uint64_t unix_time_sec) {
    return generateTotpRaw(entry.secret.view(), entry.algorithm, entry.digits, entry.period, unix_time_sec);
}

Result<TotpEntry> parseOtpAuthUri(std::string_view uri) {
    constexpr std::string_view kPrefix = "otpauth://totp/";
    if (!uri.starts_with(kPrefix) || uri.size() > 2048) {
        return makeError(ErrorCode::Format, "parseOtpAuthUri: must start with otpauth://totp/");
    }

    const std::string_view rest = uri.substr(kPrefix.size());
    const size_t qpos = rest.find('?');
    if (qpos == std::string_view::npos || qpos == 0) {
        return makeError(ErrorCode::Format, "parseOtpAuthUri: missing label or query");
    }

    auto label_res = percentDecode(rest.substr(0, qpos));
    if (!label_res.ok()) return label_res.error();
    const std::string& label = label_res.value();
    if (label.empty() || !isSafeLabelText(label)) {
        return makeError(ErrorCode::Format, "parseOtpAuthUri: invalid label");
    }

    TotpEntry entry;
    if (const Status st = crypto::randomBytes(entry.id); !st.ok()) return st;

    const size_t colon = label.find(':');
    if (colon != std::string::npos) {
        entry.issuer = label.substr(0, colon);
        entry.account = label.substr(colon + 1);
    } else {
        entry.account = label;
    }

    bool has_secret = false;
    std::string_view query = rest.substr(qpos + 1);
    while (!query.empty()) {
        const size_t amp = query.find('&');
        const std::string_view pair = (amp == std::string_view::npos) ? query : query.substr(0, amp);
        query = (amp == std::string_view::npos) ? std::string_view{} : query.substr(amp + 1);
        if (pair.empty()) continue;

        const size_t eq = pair.find('=');
        if (eq == std::string_view::npos || eq == 0) {
            return makeError(ErrorCode::Format, "parseOtpAuthUri: malformed query param");
        }
        const std::string_view key = pair.substr(0, eq);
        auto val_res = percentDecode(pair.substr(eq + 1));
        if (!val_res.ok()) return val_res.error();
        const std::string& val = val_res.value();

        if (key == "secret") {
            auto sec = decodeBase32Secret(val);
            crypto::secureZero(val_res.value().data(), val_res.value().size());
            if (!sec.ok()) return sec.error();
            entry.secret = std::move(sec.value());
            has_secret = true;
        } else if (key == "issuer") {
            if (!isSafeLabelText(val)) return makeError(ErrorCode::Format, "parseOtpAuthUri: invalid issuer");
            entry.issuer = val;
        } else if (key == "algorithm") {
            const std::string up = toUpperAscii(val);
            if (up == "SHA1") entry.algorithm = TotpAlgorithm::Sha1;
            else if (up == "SHA256") entry.algorithm = TotpAlgorithm::Sha256;
            else if (up == "SHA512") entry.algorithm = TotpAlgorithm::Sha512;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: unsupported algorithm");
        } else if (key == "digits") {
            if (val == "6") entry.digits = 6;
            else if (val == "7") entry.digits = 7;
            else if (val == "8") entry.digits = 8;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: digits must be 6..8");
        } else if (key == "period") {
            if (val == "30") entry.period = 30;
            else if (val == "60") entry.period = 60;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: period must be 30 or 60");
        }
    }

    if (!has_secret || entry.secret.empty()) {
        return makeError(ErrorCode::Format, "parseOtpAuthUri: missing secret");
    }
    return entry;
}

Result<std::string> formatOtpAuthUri(const TotpEntry& entry) {
    if (entry.secret.empty()) {
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: empty secret");
    }
    if (entry.digits < 6 || entry.digits > 8) {
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: digits must be 6..8");
    }
    if (entry.period != 30 && entry.period != 60) {
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: period must be 30 or 60");
    }
    if (!isSafeLabelText(entry.issuer) || !isSafeLabelText(entry.account)) {
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: control char in issuer/account");
    }
    if (entry.issuer.empty() && entry.account.empty()) {
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: empty label");
    }

    std::string b32 = encodeBase32Secret(entry.secret.view());
    std::string uri;
    uri.reserve(64 + entry.issuer.size() * 3 + entry.account.size() * 3 + b32.size());
    uri.append("otpauth://totp/");

    if (!entry.issuer.empty()) {
        const std::string enc_issuer = percentEncode(entry.issuer);
        uri.append(enc_issuer);
        uri.push_back(':');
        uri.append(percentEncode(entry.account));
        uri.append("?secret=");
        uri.append(b32);
        uri.append("&issuer=");
        uri.append(enc_issuer);
    } else {
        uri.append(percentEncode(entry.account));
        uri.append("?secret=");
        uri.append(b32);
    }

    crypto::secureZero(b32.data(), b32.size());

    uri.append("&algorithm=");
    uri.append(totpAlgorithmName(entry.algorithm));
    uri.append("&digits=");
    uri.append(std::to_string(entry.digits));
    uri.append("&period=");
    uri.append(std::to_string(entry.period));

    if (uri.size() > 2048) {
        crypto::secureZero(uri.data(), uri.size());
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: URI exceeds 2048 bytes");
    }
    return uri;
}

TotpVault::TotpVault(std::string vault_path, VaultOptions options)
    : vault_path_(std::move(vault_path)), options_(options), kdf_iterations_(options.pin_kdf_iterations) {}

TotpVault::~TotpVault() {
    lock();
}

uint64_t TotpVault::computeBackoffMs(uint32_t failed_attempts) noexcept {
    if (failed_attempts == 0) return 0;
    // Exponencialni zpozdeni: 1s, 2s, 4s, 8s, 16s, ..., max 900s (15 min).
    const uint32_t shift = std::min<uint32_t>(failed_attempts - 1, 16);
    const uint64_t ms = 1000ull << shift;
    return std::min<uint64_t>(ms, kMaxBackoffMs);
}

void TotpVault::lock() noexcept {
    entries_.clear();   // destruktor kazdeho TotpEntry vynuluje SecretBytes
    master_key_ = crypto::SecretBytes{};
    unlocked_ = false;
}

Status TotpVault::createWithPin(std::string_view pin) {
    if (!isValidPin(pin)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: PIN must be 6..32 digits");
    }
    if (options_.pin_kdf_iterations < kMinPinKdfIterations) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: kdf iterations too low");
    }
    lock();
    if (const Status st = crypto::randomBytes(salt_); !st.ok()) return st;
    auto key_res = derivePinKey(pin, salt_, options_.pin_kdf_iterations);
    if (!key_res.ok()) return key_res.error();

    backoff_wrapped_key_.clear();
    if (options_.backoff_key_port != nullptr) {
        auto bkey = crypto::randomSecret(crypto::kAeadKeySize);
        if (!bkey.ok()) return bkey.error();
        auto bw = options_.backoff_key_port->wrapKey(bkey.value().view());
        if (!bw.ok()) return bw.error();
        if (bw.value().empty() || bw.value().size() > 65535) {
            return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped backoff key");
        }
        backoff_wrapped_key_ = std::move(bw.value());
    }

    mode_ = UnlockMode::Pin;
    kdf_iterations_ = options_.pin_kdf_iterations;
    wrapped_key_.clear();
    failed_attempts_ = 0;
    lockout_until_ms_ = 0;
    master_key_ = std::move(key_res.value());
    unlocked_ = true;
    const Status st = serializeAndSaveLocked();
    if (!st.ok()) lock();
    return st;
}

Status TotpVault::createWithHardwareKey(VaultKeyPort& key_port) {
    lock();
    auto raw_key = crypto::randomSecret(crypto::kAeadKeySize);
    if (!raw_key.ok()) return raw_key.error();
    auto wrapped = key_port.wrapKey(raw_key.value().view());
    if (!wrapped.ok()) return wrapped.error();
    if (wrapped.value().empty() || wrapped.value().size() > 65535) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped key length");
    }

    mode_ = UnlockMode::Hardware;
    kdf_iterations_ = options_.pin_kdf_iterations;
    salt_.fill(0);
    wrapped_key_ = std::move(wrapped.value());
    backoff_wrapped_key_.clear();
    failed_attempts_ = 0;
    lockout_until_ms_ = 0;
    master_key_ = std::move(raw_key.value());
    unlocked_ = true;
    const Status st = serializeAndSaveLocked();
    if (!st.ok()) lock();
    return st;
}

Status TotpVault::unlockWithPin(std::string_view pin, uint64_t now_ms) {
    if (!isValidPin(pin)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: PIN must be 6..32 digits");
    }
    lock();
    auto file_res = readFileBytes(vault_path_);
    if (!file_res.ok()) return file_res.error();
    auto parsed_res = parseVaultFile(file_res.value());
    if (!parsed_res.ok()) return parsed_res.error();
    ParsedVaultFile f = std::move(parsed_res.value());

    if (f.mode != static_cast<uint8_t>(UnlockMode::Pin)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: vault is not PIN-protected");
    }

    // Overime integritu hlavicky a backoff poli pred jakymkoli pokusem o desifrovani.
    auto expected_mac = computeBackoffMac(f, options_.backoff_key_port);
    if (!expected_mac.ok()) return expected_mac.error();
    if (!crypto::constantTimeEqual(expected_mac.value(), f.backoff_mac)) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: backoff header integrity check failed");
    }

    failed_attempts_ = f.failed_attempts;
    lockout_until_ms_ = f.lockout_until_ms;

    if (now_ms < f.lockout_until_ms) {
        return makeError(ErrorCode::Busy, "TotpVault: PIN locked out (exponential backoff)");
    }

    auto key_res = derivePinKey(pin, f.salt, f.kdf_iterations);
    if (!key_res.ok()) return key_res.error();

    const auto aad = buildVaultAad(f.mode, f.kdf_iterations, f.salt, f.nonce, f.wrapped_key, f.backoff_wrapped_key);
    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), f.nonce, aad, f.ciphertext);
    if (!pt_res.ok()) {
        // Zaznamename chybny pokus, saturujeme scitani casu a prepocteme backoff MAC.
        f.failed_attempts = (f.failed_attempts == std::numeric_limits<uint32_t>::max()) ? f.failed_attempts : f.failed_attempts + 1;
        const uint64_t backoff = computeBackoffMs(f.failed_attempts);
        f.lockout_until_ms = (now_ms > std::numeric_limits<uint64_t>::max() - backoff)
                                 ? std::numeric_limits<uint64_t>::max()
                                 : (now_ms + backoff);
        auto new_mac = computeBackoffMac(f, options_.backoff_key_port);
        if (new_mac.ok()) {
            f.backoff_mac = new_mac.value();
            (void)io::writePrivateFile(vault_path_, encodeVaultFile(f));
        }
        failed_attempts_ = f.failed_attempts;
        lockout_until_ms_ = f.lockout_until_ms;
        return makeError(ErrorCode::VerificationFailed, "TotpVault: wrong PIN");
    }

    auto entries_res = deserializeEntries(pt_res.value().view());
    if (!entries_res.ok()) return entries_res.error();

    mode_ = UnlockMode::Pin;
    kdf_iterations_ = f.kdf_iterations;
    salt_ = f.salt;
    wrapped_key_.clear();
    backoff_wrapped_key_ = std::move(f.backoff_wrapped_key);
    failed_attempts_ = 0;
    lockout_until_ms_ = 0;
    master_key_ = std::move(key_res.value());
    entries_ = std::move(entries_res.value());
    unlocked_ = true;

    if (f.failed_attempts > 0 || f.lockout_until_ms > 0) {
        (void)serializeAndSaveLocked();
    }
    return okStatus();
}

Status TotpVault::unlockWithHardwareKey(VaultKeyPort& key_port) {
    lock();
    auto file_res = readFileBytes(vault_path_);
    if (!file_res.ok()) return file_res.error();
    auto parsed_res = parseVaultFile(file_res.value());
    if (!parsed_res.ok()) return parsed_res.error();
    ParsedVaultFile f = std::move(parsed_res.value());

    if (f.mode != static_cast<uint8_t>(UnlockMode::Hardware)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: vault is not hardware-key protected");
    }

    auto expected_mac = computeBackoffMac(f, options_.backoff_key_port);
    if (!expected_mac.ok()) return expected_mac.error();
    if (!crypto::constantTimeEqual(expected_mac.value(), f.backoff_mac)) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: header integrity check failed");
    }

    auto key_res = key_port.unwrapKey(f.wrapped_key);
    if (!key_res.ok()) return key_res.error();
    if (key_res.value().size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: unwrapped key has invalid length");
    }

    const auto aad = buildVaultAad(f.mode, f.kdf_iterations, f.salt, f.nonce, f.wrapped_key, f.backoff_wrapped_key);
    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), f.nonce, aad, f.ciphertext);
    if (!pt_res.ok()) return makeError(ErrorCode::VerificationFailed, "TotpVault: decryption failed");

    auto entries_res = deserializeEntries(pt_res.value().view());
    if (!entries_res.ok()) return entries_res.error();

    mode_ = UnlockMode::Hardware;
    kdf_iterations_ = f.kdf_iterations;
    salt_ = f.salt;
    wrapped_key_ = std::move(f.wrapped_key);
    backoff_wrapped_key_ = std::move(f.backoff_wrapped_key);
    failed_attempts_ = 0;
    lockout_until_ms_ = 0;
    master_key_ = std::move(key_res.value());
    entries_ = std::move(entries_res.value());
    unlocked_ = true;
    return okStatus();
}

Status TotpVault::addEntry(TotpEntry entry) {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    if (entries_.size() >= kMaxVaultEntries) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: max 1024 entries exceeded");
    }
    if (entry.secret.empty() || entry.secret.size() > kMaxEntryFieldBytes ||
        entry.issuer.size() > kMaxEntryFieldBytes || entry.account.size() > kMaxEntryFieldBytes) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid entry field length");
    }
    if (entry.digits < 6 || entry.digits > 8 || (entry.period != 30 && entry.period != 60)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid TOTP parameters");
    }
    entries_.push_back(std::move(entry));
    return okStatus();
}

Status TotpVault::removeEntry(const TotpEntryId& id) {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    const auto it = std::find_if(entries_.begin(), entries_.end(), [&](const TotpEntry& e) { return e.id == id; });
    if (it == entries_.end()) return makeError(ErrorCode::NotFound, "TotpVault: entry not found");
    entries_.erase(it);
    return okStatus();
}

Result<std::vector<TotpEntryInfo>> TotpVault::listEntries() const {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    std::vector<TotpEntryInfo> out;
    out.reserve(entries_.size());
    for (const auto& e : entries_) {
        out.push_back(TotpEntryInfo{e.id, e.issuer, e.account, e.algorithm, e.digits, e.period});
    }
    return out;
}

Result<std::vector<TotpEntry>> TotpVault::exportEntries() const {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    std::vector<TotpEntry> out;
    out.reserve(entries_.size());
    for (const auto& e : entries_) {
        TotpEntry copy;
        copy.id        = e.id;
        copy.issuer    = e.issuer;
        copy.account   = e.account;
        copy.algorithm = e.algorithm;
        copy.digits    = e.digits;
        copy.period    = e.period;
        copy.secret    = e.secret.clone();
        out.push_back(std::move(copy));
    }
    return out;
}

Result<std::string> TotpVault::exportEntryUri(const TotpEntryId& id) const {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    for (const auto& e : entries_) {
        if (e.id == id) return formatOtpAuthUri(e);
    }
    return makeError(ErrorCode::NotFound, "TotpVault: entry not found");
}

Result<std::string> TotpVault::generateCode(const TotpEntryId& id, uint64_t unix_time_sec) const {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    for (const auto& e : entries_) {
        if (e.id == id) return generateTotp(e, unix_time_sec);
    }
    return makeError(ErrorCode::NotFound, "TotpVault: entry not found");
}

Status TotpVault::save() {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    return serializeAndSaveLocked();
}

Status TotpVault::serializeAndSaveLocked() {
    ParsedVaultFile f;
    f.mode = static_cast<uint8_t>(mode_);
    f.kdf_iterations = kdf_iterations_;
    f.failed_attempts = failed_attempts_;
    f.lockout_until_ms = lockout_until_ms_;
    f.salt = salt_;
    f.wrapped_key = wrapped_key_;
    f.backoff_wrapped_key = backoff_wrapped_key_;
    if (const Status st = crypto::randomBytes(f.nonce); !st.ok()) return st;

    std::vector<uint8_t> plaintext = serializeEntries(entries_);
    const auto aad = buildVaultAad(f.mode, f.kdf_iterations, f.salt, f.nonce, f.wrapped_key, f.backoff_wrapped_key);
    auto sealed = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, master_key_.view(), f.nonce, aad, plaintext);
    crypto::secureZero(plaintext.data(), plaintext.size());
    if (!sealed.ok()) return sealed.error();

    f.ciphertext = std::move(sealed.value());
    auto mac = computeBackoffMac(f, options_.backoff_key_port);
    if (!mac.ok()) return mac.error();
    f.backoff_mac = mac.value();

    return io::writePrivateFile(vault_path_, encodeVaultFile(f));
}

}  // namespace apchat::totp
