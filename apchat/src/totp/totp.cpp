// @component apchat_totp
// @purpose   Implementace RFC 6238 TOTP (HMAC-SHA1/256/512), Base32, otpauth:// parseru, PlatformVaultKeyPort a sifrovaneho trezoru TotpVault.
// @depends   core, crypto, io
// @thread    any
#include <apchat/totp/totp.h>
#include <apchat/totp/totp_export.h>

#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/platform_secret_store.h>
#include <ithaca/crypto/random.h>
#include <ithaca/io/private_file.h>

#include <mbedtls/md.h>

#include <algorithm>
#include <cassert>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>

#if !defined(_WIN32)
#  include <cerrno>
#  include <fcntl.h>
#  include <unistd.h>
#endif

namespace apchat::totp {
namespace {

constexpr uint8_t          kVaultMagic[8]           = {'A', 'P', 'T', 'V', '4', 0, 0, 0};
constexpr uint8_t          kPlatformKeyPortMagic[8] = {'A', 'P', 'T', 'P', 'K', 'P', '2', 0};
constexpr size_t           kPlatformKeyPortBlobSize = 8 + 8 + crypto::kAeadKeySize;   // 48 B
constexpr std::string_view kPlatformServiceName     = "apchat.totp.vault";

constexpr uint8_t kVaultFlagPinOnlyTest = 0x01u;
constexpr uint8_t kVaultFlagHasEpoch    = 0x02u;
constexpr uint8_t kVaultKnownFlagsMask  = static_cast<uint8_t>(kVaultFlagPinOnlyTest | kVaultFlagHasEpoch);

constexpr uint8_t kInfoKhw[]        = {'a', 'p', 'c', 'h', 'a', 't', '-', 't', 'o', 't', 'p', '-', 'v', 'a', 'u', 'l', 't', '-', 'k', 'h', 'w', '-', 'v', '2'};
constexpr uint8_t kInfoMac[]        = {'a', 'p', 'c', 'h', 'a', 't', '-', 't', 'o', 't', 'p', '-', 'v', 'a', 'u', 'l', 't', '-', 'm', 'a', 'c', '-', 'v', '2'};
constexpr uint8_t kInfoPinHwV2[]    = {'a', 'p', 'c', 'h', 'a', 't', '-', 't', 'o', 't', 'p', '-', 'v', 'a', 'u', 'l', 't', '-', 'p', 'i', 'n', '-', 'h', 'w', '-', 'v', '2'};
constexpr uint8_t kInfoPinTestV2[]  = {'a', 'p', 'c', 'h', 'a', 't', '-', 't', 'o', 't', 'p', '-', 'v', 'a', 'u', 'l', 't', '-', 'p', 'i', 'n', '-', 't', 'e', 's', 't', '-', 'v', '2'};
constexpr uint8_t kPinWrapAad[]     = {'a', 'p', 'c', 'h', 'a', 't', '-', 't', 'o', 't', 'p', '-', 'm', 'k', '-', 'p', 'i', 'n', '-', 'v', '2'};

constexpr size_t kWrappedMasterKeySize = crypto::kAeadNonceSize + crypto::kAeadKeySize + crypto::kAeadTagSize;   // 60 B

constexpr uint32_t kFastTestArgon2MemKib     = 64;
constexpr uint32_t kFastTestArgon2Iterations = 2;
constexpr uint8_t  kFastTestArgon2Lanes      = 1;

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

void writeBe16(std::span<uint8_t> dst, size_t& pos, uint16_t v) noexcept {
    dst[pos++] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[pos++] = static_cast<uint8_t>(v & 0xFF);
}

void writeBe32(std::span<uint8_t> dst, size_t& pos, uint32_t v) noexcept {
    dst[pos++] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[pos++] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[pos++] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[pos++] = static_cast<uint8_t>(v & 0xFF);
}

void writeBe64(std::span<uint8_t> dst, size_t& pos, uint64_t v) noexcept {
    for (int shift = 56; shift >= 0; shift -= 8) {
        dst[pos++] = static_cast<uint8_t>((v >> shift) & 0xFF);
    }
}

void writeBytes(std::span<uint8_t> dst, size_t& pos, ByteView src) noexcept {
    if (!src.empty()) {
        std::memcpy(dst.data() + pos, src.data(), src.size());
        pos += src.size();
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

uint64_t systemUnixTimeMs() noexcept {
    const auto dur = std::chrono::system_clock::now().time_since_epoch();
    if (dur.count() <= 0) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(dur).count());
}

uint64_t systemUnixTimeSec() noexcept {
    const auto dur = std::chrono::system_clock::now().time_since_epoch();
    if (dur.count() <= 0) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(dur).count());
}

bool isValidPin(std::string_view pin) noexcept {
    if (pin.size() < kMinPinDigits || pin.size() > kMaxPinDigits) return false;
    for (const char ch : pin) {
        if (ch < '0' || ch > '9') return false;
    }
    return true;
}

bool isValidCode6(std::string_view code) noexcept {
    if (code.size() != 6) return false;
    for (const char ch : code) {
        if (ch < '0' || ch > '9') return false;
    }
    return true;
}

bool isAllowedKdfIterations(uint32_t iterations, bool allow_fast_kdf_for_tests) noexcept {
    const uint32_t min_iter = allow_fast_kdf_for_tests ? kMinFastTestKdfIterations : kMinPinKdfIterations;
    return iterations >= min_iter && iterations <= kMaxPinKdfIterations;
}

bool isAllowedVaultArgon2Params(uint32_t mem_kib, uint32_t iterations, uint8_t parallelism,
                                bool allow_fast_kdf_for_tests) noexcept {
    if (parallelism == 0 || parallelism > kMaxVaultArgon2Parallelism) return false;
    if (mem_kib > kMaxVaultArgon2MemKib) return false;
    if (iterations == 0 || iterations > kMaxVaultArgon2Iterations) return false;
    if (allow_fast_kdf_for_tests) {
        return mem_kib >= 8u * static_cast<uint32_t>(parallelism);
    }
    return mem_kib >= kMinVaultArgon2MemKib && iterations >= kMinVaultArgon2Iterations;
}

Result<Argon2idParams> resolveCreateArgon2Params(const VaultOptions& opts) {
    if (!isAllowedKdfIterations(opts.pin_kdf_iterations, opts.allow_fast_kdf_for_tests)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: kdf iterations out of allowed bounds");
    }
    Argon2idParams params;
    if (opts.allow_fast_kdf_for_tests &&
        opts.argon2_mem_kib == kDefaultVaultArgon2MemKib &&
        opts.argon2_iterations == kDefaultVaultArgon2Iterations &&
        opts.argon2_parallelism == kDefaultVaultArgon2Parallelism) {
        params.mem_kib     = kFastTestArgon2MemKib;
        params.iterations  = kFastTestArgon2Iterations;
        params.parallelism = kFastTestArgon2Lanes;
    } else {
        params.mem_kib     = opts.argon2_mem_kib;
        params.iterations  = opts.argon2_iterations;
        params.parallelism = opts.argon2_parallelism;
        if (!opts.allow_fast_kdf_for_tests && opts.pin_kdf_iterations > 1200000 &&
            params.iterations < kMaxVaultArgon2Iterations) {
            params.iterations += 1;
        }
    }
    if (!isAllowedVaultArgon2Params(params.mem_kib, params.iterations, params.parallelism,
                                    opts.allow_fast_kdf_for_tests)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: Argon2id parameters out of allowed bounds");
    }
    return params;
}

bool isSafeLabelText(std::string_view s) noexcept {
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

Status validateVaultEntry(const TotpEntry& entry) {
    if (entry.secret.empty() || entry.secret.size() > kMaxEntryFieldBytes ||
        entry.issuer.size() > kMaxEntryFieldBytes || entry.account.size() > kMaxEntryFieldBytes) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid entry field length");
    }
    if (!isSafeLabelText(entry.issuer) || !isSafeLabelText(entry.account)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: control char in entry issuer/account");
    }
    const uint8_t alg_val = static_cast<uint8_t>(entry.algorithm);
    if (alg_val > static_cast<uint8_t>(TotpAlgorithm::Sha512)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid TOTP algorithm");
    }
    if (entry.digits < 6 || entry.digits > 8 || (entry.period != 30 && entry.period != 60)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid TOTP parameters");
    }
    return okStatus();
}

bool isSameTotpCredential(const TotpEntry& a, const TotpEntry& b) noexcept {
    if (a.id == b.id) return true;
    if (a.algorithm != b.algorithm || a.digits != b.digits || a.period != b.period) return false;
    if (a.issuer != b.issuer || a.account != b.account) return false;
    return crypto::constantTimeEqual(a.secret.view(), b.secret.view());
}

TotpEntry cloneTotpEntry(const TotpEntry& src) {
    TotpEntry copy;
    copy.id        = src.id;
    copy.issuer    = src.issuer;
    copy.account   = src.account;
    copy.algorithm = src.algorithm;
    copy.digits    = src.digits;
    copy.period    = src.period;
    copy.secret    = src.secret.clone();
    return copy;
}

int hexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string hexEncodeLower(ByteView data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (const uint8_t b : data) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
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
    out.reserve(input.size() * 3);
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

Status ensureParentDirectoryExists(const std::string& vault_path) {
    const std::filesystem::path p(vault_path);
    const std::filesystem::path parent = p.parent_path();
    if (parent.empty()) return okStatus();
    std::error_code ec;
    if (!std::filesystem::is_directory(parent, ec) || ec) {
        return makeError(ErrorCode::Io, "TotpVault: parent directory does not exist");
    }
    return okStatus();
}

// Bezpecne prepsani souboru na miste nulami, fsync a smazani (vcetne pripadneho .tmp).
Status secureWipeAndRemoveFile(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove(path + ".tmp", ec);
    ec.clear();
    if (!std::filesystem::exists(path, ec)) {
        return okStatus();
    }
    const auto fsize = std::filesystem::file_size(path, ec);
    const size_t wipe_total =
        (!ec && fsize > 0 && fsize <= 16ull * 1024ull * 1024ull) ? static_cast<size_t>(fsize) : 4096u;

    std::array<uint8_t, 4096> zeros{};
#if !defined(_WIN32)
    const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t remaining = wipe_total;
        while (remaining > 0) {
            const size_t chunk = std::min(remaining, zeros.size());
            const ssize_t written = ::write(fd, zeros.data(), chunk);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) break;
            remaining -= static_cast<size_t>(written);
        }
        (void)::fsync(fd);
        ::close(fd);
    }
#else
    {
        std::fstream out(path, std::ios::binary | std::ios::in | std::ios::out);
        if (out.is_open()) {
            size_t remaining = wipe_total;
            while (remaining > 0 && out.good()) {
                const size_t chunk = std::min(remaining, zeros.size());
                out.write(reinterpret_cast<const char*>(zeros.data()), static_cast<std::streamsize>(chunk));
                remaining -= chunk;
            }
            out.flush();
        }
    }
#endif

    ec.clear();
    std::filesystem::remove(path, ec);
    if (ec && std::filesystem::exists(path, ec)) {
        return makeError(ErrorCode::Io, "TotpVault: failed to delete vault file");
    }
    return okStatus();
}

Result<crypto::SecretBytes> derivePinArgon2Key(std::string_view pin, ByteView salt, const Argon2idParams& params) {
    const ByteView pin_bytes(reinterpret_cast<const uint8_t*>(pin.data()), pin.size());
    return argon2idDerive(pin_bytes, salt, params, crypto::kAeadKeySize);
}

Result<crypto::SecretBytes> derivePinWrappingKek(ByteView salt, ByteView k_pin,
                                                 const crypto::SecretBytes* optional_k_hw) {
    if (k_pin.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::Internal, "TotpVault: invalid K_pin length");
    }
    if (optional_k_hw != nullptr) {
        if (optional_k_hw->size() != crypto::kAeadKeySize) {
            return makeError(ErrorCode::Internal, "TotpVault: invalid K_hw length");
        }
        // HKDF-SHA256(salt = salt, IKM = K_pin || K_hw, info = "apchat-totp-vault-pin-hw-v2") (C-05).
        crypto::SecretBytes ikm(crypto::kAeadKeySize * 2);
        auto dst = ikm.mutableView();
        std::memcpy(dst.data(), k_pin.data(), crypto::kAeadKeySize);
        std::memcpy(dst.data() + crypto::kAeadKeySize, optional_k_hw->data(), crypto::kAeadKeySize);
        return crypto::hkdfSha256(salt, ikm.view(), kInfoPinHwV2, crypto::kAeadKeySize);
    }
    return crypto::hkdfSha256(salt, k_pin, kInfoPinTestV2, crypto::kAeadKeySize);
}

Result<std::vector<uint8_t>> wrapMasterKeyWithKek(ByteView kek, ByteView master_key) {
    if (kek.size() != crypto::kAeadKeySize || master_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::Internal, "TotpVault: invalid key size for master key wrap");
    }
    std::array<uint8_t, crypto::kAeadNonceSize> wrap_nonce{};
    if (const Status st = crypto::randomBytes(wrap_nonce); !st.ok()) return st;
    auto ct = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, kek, wrap_nonce, kPinWrapAad, master_key);
    if (!ct.ok()) return ct.error();
    std::vector<uint8_t> out;
    out.reserve(wrap_nonce.size() + ct.value().size());
    out.insert(out.end(), wrap_nonce.begin(), wrap_nonce.end());
    out.insert(out.end(), ct.value().begin(), ct.value().end());
    assert(out.size() == kWrappedMasterKeySize);
    return out;
}

Result<crypto::SecretBytes> unwrapMasterKeyWithKek(ByteView kek, ByteView wrapped_mk) {
    if (kek.size() != crypto::kAeadKeySize || wrapped_mk.size() != kWrappedMasterKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: invalid wrapped master key");
    }
    return crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, kek,
                            wrapped_mk.subspan(0, crypto::kAeadNonceSize), kPinWrapAad,
                            wrapped_mk.subspan(crypto::kAeadNonceSize));
}

struct DerivedHardwareSecrets {
    crypto::SecretBytes k_hw;
    crypto::SecretBytes k_mac;
};

Result<DerivedHardwareSecrets> deriveSecretsFromRootHw(ByteView salt, ByteView root_hw_secret) {
    if (root_hw_secret.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: invalid hardware root secret size");
    }
    auto khw = crypto::hkdfSha256(salt, root_hw_secret, kInfoKhw, crypto::kAeadKeySize);
    if (!khw.ok()) return khw.error();
    auto kmac = crypto::hkdfSha256(salt, root_hw_secret, kInfoMac, crypto::kAeadKeySize);
    if (!kmac.ok()) return kmac.error();
    DerivedHardwareSecrets out;
    out.k_hw  = std::move(khw.value());
    out.k_mac = std::move(kmac.value());
    return out;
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
    uint8_t                 mode               = 0;
    uint32_t                argon2_mem_kib     = kDefaultVaultArgon2MemKib;
    uint32_t                failed_attempts    = 0;
    uint64_t                lockout_until_ms   = 0;
    uint32_t                argon2_iterations  = kDefaultVaultArgon2Iterations;
    uint8_t                 argon2_parallelism = kDefaultVaultArgon2Parallelism;
    uint8_t                 flags              = 0;
    uint64_t                file_epoch         = 0;
    uint64_t                max_seen_now_ms    = 0;
    std::array<uint8_t, 16> salt{};
    std::array<uint8_t, 12> nonce{};
    std::vector<uint8_t>    pin_wrapped_mk;
    std::vector<uint8_t>    wrapped_key;
    std::vector<uint8_t>    backoff_wrapped_key;
    crypto::Sha256Digest    backoff_mac{};
    std::vector<uint8_t>    ciphertext;
};

std::vector<uint8_t> buildVaultAad(const ParsedVaultFile& f) {
    std::vector<uint8_t> aad;
    aad.reserve(8 + 1 + 4 + 4 + 1 + 1 + 16 + 12 +
                2 + f.pin_wrapped_mk.size() + 2 + f.wrapped_key.size() + 2 + f.backoff_wrapped_key.size());
    aad.insert(aad.end(), std::begin(kVaultMagic), std::end(kVaultMagic));
    aad.push_back(f.mode);
    appendBe32(aad, f.argon2_mem_kib);
    appendBe32(aad, f.argon2_iterations);
    aad.push_back(f.argon2_parallelism);
    aad.push_back(static_cast<uint8_t>(f.flags & kVaultFlagPinOnlyTest));
    aad.insert(aad.end(), f.salt.begin(), f.salt.end());
    aad.insert(aad.end(), f.nonce.begin(), f.nonce.end());
    appendBe16(aad, static_cast<uint16_t>(f.pin_wrapped_mk.size()));
    aad.insert(aad.end(), f.pin_wrapped_mk.begin(), f.pin_wrapped_mk.end());
    appendBe16(aad, static_cast<uint16_t>(f.wrapped_key.size()));
    aad.insert(aad.end(), f.wrapped_key.begin(), f.wrapped_key.end());
    appendBe16(aad, static_cast<uint16_t>(f.backoff_wrapped_key.size()));
    aad.insert(aad.end(), f.backoff_wrapped_key.begin(), f.backoff_wrapped_key.end());
    return aad;
}

Result<crypto::Sha256Digest> computeBackoffMacWithKey(const ParsedVaultFile& f, ByteView mac_key) {
    if (mac_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: invalid backoff MAC key");
    }
    auto ct_hash = crypto::sha256(f.ciphertext);
    if (!ct_hash.ok()) return ct_hash.error();

    std::vector<uint8_t> msg;
    msg.reserve(8 + 1 + 4 + 4 + 8 + 4 + 1 + 1 + 8 + 8 + 16 + 12 +
                2 + f.pin_wrapped_mk.size() + 2 + f.wrapped_key.size() + 2 + f.backoff_wrapped_key.size() + 32);
    msg.insert(msg.end(), std::begin(kVaultMagic), std::end(kVaultMagic));
    msg.push_back(f.mode);
    appendBe32(msg, f.argon2_mem_kib);
    appendBe32(msg, f.failed_attempts);
    appendBe64(msg, f.lockout_until_ms);
    appendBe32(msg, f.argon2_iterations);
    msg.push_back(f.argon2_parallelism);
    msg.push_back(f.flags);
    appendBe64(msg, f.file_epoch);
    appendBe64(msg, f.max_seen_now_ms);
    msg.insert(msg.end(), f.salt.begin(), f.salt.end());
    msg.insert(msg.end(), f.nonce.begin(), f.nonce.end());
    appendBe16(msg, static_cast<uint16_t>(f.pin_wrapped_mk.size()));
    msg.insert(msg.end(), f.pin_wrapped_mk.begin(), f.pin_wrapped_mk.end());
    appendBe16(msg, static_cast<uint16_t>(f.wrapped_key.size()));
    msg.insert(msg.end(), f.wrapped_key.begin(), f.wrapped_key.end());
    appendBe16(msg, static_cast<uint16_t>(f.backoff_wrapped_key.size()));
    msg.insert(msg.end(), f.backoff_wrapped_key.begin(), f.backoff_wrapped_key.end());
    msg.insert(msg.end(), ct_hash.value().begin(), ct_hash.value().end());

    return crypto::hmacSha256(mac_key, msg);
}

Result<DerivedHardwareSecrets> unwrapVaultHardwareSecrets(const ParsedVaultFile& f, VaultKeyPort* bport,
                                                          bool allow_pin_only_for_tests) {
    if ((f.flags & kVaultFlagPinOnlyTest) != 0) {
        if (!allow_pin_only_for_tests) {
            return makeError(ErrorCode::Format, "TotpVault: PIN-only test vault rejected in production");
        }
        if (f.backoff_wrapped_key.size() != crypto::kAeadKeySize) {
            return makeError(ErrorCode::Format, "TotpVault: invalid test backoff secret size");
        }
        return deriveSecretsFromRootHw(f.salt, f.backoff_wrapped_key);
    }
    if (bport == nullptr || f.backoff_wrapped_key.empty()) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: hardware/platform key port required");
    }
    auto root_hw = bport->unwrapKey(f.backoff_wrapped_key);
    if (!root_hw.ok() || root_hw.value().size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: failed to unwrap hardware secret");
    }
    return deriveSecretsFromRootHw(f.salt, root_hw.value().view());
}

struct EpochVerifyState {
    bool     has_epoch        = false;
    bool     needs_epoch_heal = false;
    uint64_t hw_epoch         = 0;
};

// Atomicka kontrola monotonni epochy (N, N+1) s ochranou proti rollbacku a zotavenim po prerusenem commitu (H-10).
Result<EpochVerifyState> verifyVaultEpoch(const ParsedVaultFile& f, VaultKeyPort* bport,
                                          bool allow_pin_only_for_tests) {
    EpochVerifyState st;
    if ((f.flags & kVaultFlagPinOnlyTest) != 0 && allow_pin_only_for_tests && bport == nullptr) {
        if ((f.flags & kVaultFlagHasEpoch) != 0 || f.file_epoch != 0) {
            return makeError(ErrorCode::VerificationFailed, "TotpVault: unexpected epoch in PIN-only test vault");
        }
        return st;
    }
    if (bport == nullptr) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: missing hardware/platform key port");
    }
    auto ep_res = bport->readEpoch();
    if (!ep_res.ok()) {
        if (ep_res.error().code == ErrorCode::Unsupported) {
            if ((f.flags & kVaultFlagHasEpoch) != 0 || f.file_epoch != 0) {
                return makeError(ErrorCode::VerificationFailed, "TotpVault: epoch-protected vault requires epoch port");
            }
            return st;
        }
        if (ep_res.error().code == ErrorCode::NotFound) {
            // Povoleno VYHRADNE pri zotaveni z preruseneho prvniho zapisu (file_epoch == 1, hw_epoch == 0 -> N+1).
            st.has_epoch = true;
            st.hw_epoch  = 0;
        } else {
            return makeError(ErrorCode::VerificationFailed, "TotpVault: failed to read monotonic epoch");
        }
    } else {
        st.has_epoch = true;
        st.hw_epoch  = ep_res.value();
    }

    if ((f.flags & kVaultFlagHasEpoch) == 0 || f.file_epoch == 0) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: missing monotonic epoch in vault header");
    }
    if (f.file_epoch < st.hw_epoch) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault epoch rollback detected");
    }
    if (st.hw_epoch < std::numeric_limits<uint64_t>::max() && f.file_epoch > st.hw_epoch + 1) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: forged or corrupted vault epoch jump");
    }
    st.needs_epoch_heal = (f.file_epoch == st.hw_epoch + 1);
    return st;
}

Result<std::optional<uint64_t>> queryEpochForWrite(VaultKeyPort* port) {
    if (port == nullptr) {
        return std::optional<uint64_t>(std::nullopt);
    }
    auto ep_res = port->readEpoch();
    if (ep_res.ok()) {
        if (ep_res.value() == std::numeric_limits<uint64_t>::max()) {
            return makeError(ErrorCode::Internal, "TotpVault: backoff epoch overflow");
        }
        return std::optional<uint64_t>(ep_res.value() + 1);
    }
    if (ep_res.error().code == ErrorCode::Unsupported) {
        return std::optional<uint64_t>(std::nullopt);
    }
    if (ep_res.error().code == ErrorCode::NotFound) {
        return std::optional<uint64_t>(1ull);
    }
    return ep_res.error();
}

std::vector<uint8_t> encodeVaultFile(const ParsedVaultFile& f) {
    std::vector<uint8_t> out;
    out.reserve(75 + 2 + f.pin_wrapped_mk.size() + 2 + f.wrapped_key.size() +
                2 + f.backoff_wrapped_key.size() + 32 + 4 + f.ciphertext.size());
    out.insert(out.end(), std::begin(kVaultMagic), std::end(kVaultMagic));   // 0..7 (8 B)
    out.push_back(f.mode);                                                    // 8 (1 B)
    appendBe32(out, f.argon2_mem_kib);                                        // 9..12 (4 B)
    appendBe32(out, f.failed_attempts);                                       // 13..16 (4 B)
    appendBe64(out, f.lockout_until_ms);                                      // 17..24 (8 B)
    appendBe32(out, f.argon2_iterations);                                     // 25..28 (4 B)
    out.push_back(f.argon2_parallelism);                                      // 29 (1 B)
    out.push_back(f.flags);                                                   // 30 (1 B)
    appendBe64(out, f.file_epoch);                                            // 31..38 (8 B)
    appendBe64(out, f.max_seen_now_ms);                                       // 39..46 (8 B)
    out.insert(out.end(), f.salt.begin(), f.salt.end());                      // 47..62 (16 B)
    out.insert(out.end(), f.nonce.begin(), f.nonce.end());                    // 63..74 (12 B)
    appendBe16(out, static_cast<uint16_t>(f.pin_wrapped_mk.size()));
    out.insert(out.end(), f.pin_wrapped_mk.begin(), f.pin_wrapped_mk.end());
    appendBe16(out, static_cast<uint16_t>(f.wrapped_key.size()));
    out.insert(out.end(), f.wrapped_key.begin(), f.wrapped_key.end());
    appendBe16(out, static_cast<uint16_t>(f.backoff_wrapped_key.size()));
    out.insert(out.end(), f.backoff_wrapped_key.begin(), f.backoff_wrapped_key.end());
    out.insert(out.end(), f.backoff_mac.begin(), f.backoff_mac.end());
    appendBe32(out, static_cast<uint32_t>(f.ciphertext.size()));
    out.insert(out.end(), f.ciphertext.begin(), f.ciphertext.end());
    return out;
}

Result<ParsedVaultFile> parseVaultFile(ByteView data, bool allow_fast_kdf_for_tests,
                                       bool allow_pin_only_for_tests) {
    constexpr size_t kMinHeader = 75 + 2 + 2 + 2 + 32 + 4;
    if (data.size() < kMinHeader || std::memcmp(data.data(), kVaultMagic, 8) != 0) {
        return makeError(ErrorCode::Format, "TotpVault: invalid vault header");
    }
    ParsedVaultFile f;
    size_t pos = 8;
    f.mode = data[pos++];
    if (f.mode < 1 || f.mode > 3) {
        return makeError(ErrorCode::Format, "TotpVault: invalid unlock mode");
    }
    f.argon2_mem_kib = readBe32(data.subspan(pos, 4));
    pos += 4;
    f.failed_attempts = readBe32(data.subspan(pos, 4));
    pos += 4;
    f.lockout_until_ms = readBe64(data.subspan(pos, 8));
    pos += 8;
    f.argon2_iterations = readBe32(data.subspan(pos, 4));
    pos += 4;
    f.argon2_parallelism = data[pos++];
    f.flags = data[pos++];
    if ((f.flags & ~kVaultKnownFlagsMask) != 0) {
        return makeError(ErrorCode::Format, "TotpVault: unknown vault flags");
    }
    if ((f.flags & kVaultFlagPinOnlyTest) != 0 && !allow_pin_only_for_tests) {
        return makeError(ErrorCode::Format, "TotpVault: PIN-only test vault rejected in production");
    }
    if (!isAllowedVaultArgon2Params(f.argon2_mem_kib, f.argon2_iterations, f.argon2_parallelism,
                                    allow_fast_kdf_for_tests)) {
        return makeError(ErrorCode::Format, "TotpVault: Argon2id parameters out of allowed bounds");
    }

    f.file_epoch = readBe64(data.subspan(pos, 8));
    pos += 8;
    f.max_seen_now_ms = readBe64(data.subspan(pos, 8));
    pos += 8;
    std::memcpy(f.salt.data(), data.data() + pos, 16);
    pos += 16;
    std::memcpy(f.nonce.data(), data.data() + pos, 12);
    pos += 12;
    assert(pos == 75);

    const uint16_t pmk_len = readBe16(data.subspan(pos, 2));
    pos += 2;
    if (data.size() - pos < static_cast<size_t>(pmk_len) + 2 + 2 + 32 + 4) {
        return makeError(ErrorCode::Format, "TotpVault: truncated pin_wrapped_mk");
    }
    f.pin_wrapped_mk.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                            data.begin() + static_cast<std::ptrdiff_t>(pos + pmk_len));
    pos += pmk_len;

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

// Dvoupruduchova serializace primo do SecretBytes presne velikosti (0 realokaci na halde).
crypto::SecretBytes serializeEntries(const std::vector<TotpEntry>& entries) {
    size_t total_size = 4;
    for (const auto& e : entries) {
        total_size += 16 + 2 + e.issuer.size() + 2 + e.account.size() + 1 + 1 + 4 + 2 + e.secret.size();
    }

    crypto::SecretBytes out(total_size);
    std::span<uint8_t> dst = out.mutableView();
    size_t pos = 0;

    writeBe32(dst, pos, static_cast<uint32_t>(entries.size()));
    for (const auto& e : entries) {
        writeBytes(dst, pos, e.id);
        writeBe16(dst, pos, static_cast<uint16_t>(e.issuer.size()));
        writeBytes(dst, pos, ByteView(reinterpret_cast<const uint8_t*>(e.issuer.data()), e.issuer.size()));
        writeBe16(dst, pos, static_cast<uint16_t>(e.account.size()));
        writeBytes(dst, pos, ByteView(reinterpret_cast<const uint8_t*>(e.account.data()), e.account.size()));
        dst[pos++] = static_cast<uint8_t>(e.algorithm);
        dst[pos++] = e.digits;
        writeBe32(dst, pos, e.period);
        writeBe16(dst, pos, static_cast<uint16_t>(e.secret.size()));
        writeBytes(dst, pos, e.secret.view());
    }
    assert(pos == total_size);
    return out;
}

Result<std::vector<TotpEntry>> deserializeEntries(ByteView data) {
    if (data.size() < 4) return makeError(ErrorCode::Format, "TotpVault: invalid plaintext");
    size_t pos = 0;
    const uint32_t count = readBe32(data.subspan(pos, 4));
    pos += 4;
    if (count > kMaxVaultEntries) return makeError(ErrorCode::Format, "TotpVault: too many entries");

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

        if (const Status vst = validateVaultEntry(e); !vst.ok()) {
            return makeError(ErrorCode::Format, vst.message);
        }

        entries.push_back(std::move(e));
    }
    if (pos != data.size()) return makeError(ErrorCode::Format, "TotpVault: trailing bytes in plaintext");
    return entries;
}

// Minimalni FIPS 180-4 SHA-1 + RFC 2104 HMAC-SHA1 vyhradne pro RFC 6238 TOTP.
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
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (size_t i = 0; i < 5; ++i) {
        out[i * 4]     = static_cast<uint8_t>((hs[i] >> 24) & 0xFF);
        out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xFF);
        out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xFF);
        out[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xFF);
    }
    crypto::secureZero(hs, sizeof(hs));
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
    auto res = sha1Compute(outer);
    crypto::secureZero(k_block, sizeof(k_block));
    crypto::secureZero(outer, sizeof(outer));
    return res;
}

}  // namespace

// =================================================================================================
// PlatformVaultKeyPort nad ithaca::crypto::PlatformSecretStore (C-05, C-08, L-23)
// =================================================================================================

PlatformVaultKeyPort::PlatformVaultKeyPort(std::string_view vault_path) {
    std::error_code ec;
    const std::filesystem::path raw_path(vault_path);
    std::filesystem::path norm = std::filesystem::weakly_canonical(raw_path, ec);
    if (ec || norm.empty()) {
        ec.clear();
        norm = std::filesystem::absolute(raw_path, ec);
        if (ec || norm.empty()) norm = raw_path;
    }
    norm = norm.lexically_normal();
    const std::string norm_str = norm.generic_string();

    auto digest = crypto::sha256(ByteView(reinterpret_cast<const uint8_t*>(norm_str.data()), norm_str.size()));
    if (digest.ok()) {
        account_ = "vault-" + hexEncodeLower(digest.value());
    } else {
        account_ = "vault-fallback";
    }

    const std::filesystem::path parent = norm.parent_path();
    metadata_dir_ = parent.empty() ? std::string(".") : parent.string();

    constexpr std::string_view kAadPrefix = "apchat-totp-platform-kp-v2:";
    aad_.reserve(kAadPrefix.size() + account_.size());
    aad_.insert(aad_.end(), kAadPrefix.begin(), kAadPrefix.end());
    aad_.insert(aad_.end(), account_.begin(), account_.end());
}

Result<std::vector<uint8_t>> PlatformVaultKeyPort::wrapKey(ByteView raw_master_key) {
    if (raw_master_key.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::InvalidArgument, "PlatformVaultKeyPort: key must be 32 bytes");
    }

    uint64_t epoch = 0;
    crypto::SecretBytes kek;

    auto loaded = crypto::PlatformSecretStore::loadSecret(kPlatformServiceName, account_, metadata_dir_);
    if (loaded.ok()) {
        if (loaded.value().size() != kPlatformKeyPortBlobSize ||
            std::memcmp(loaded.value().data(), kPlatformKeyPortMagic, sizeof(kPlatformKeyPortMagic)) != 0) {
            return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: corrupted platform secret");
        }
        epoch = readBe64(loaded.value().view().subspan(8, 8));
        kek   = crypto::SecretBytes(loaded.value().view().subspan(16, crypto::kAeadKeySize));
    } else if (loaded.error().code == ErrorCode::NotFound) {
        auto fresh_kek = crypto::randomSecret(crypto::kAeadKeySize);
        if (!fresh_kek.ok()) return fresh_kek.error();
        kek = std::move(fresh_kek.value());

        crypto::SecretBytes blob(kPlatformKeyPortBlobSize);
        auto dst = blob.mutableView();
        size_t pos = 0;
        writeBytes(dst, pos, kPlatformKeyPortMagic);
        writeBe64(dst, pos, epoch);
        writeBytes(dst, pos, kek.view());
        if (const Status st = crypto::PlatformSecretStore::storeSecret(kPlatformServiceName, account_,
                                                                       metadata_dir_, blob.view());
            !st.ok()) {
            return st;
        }
    } else {
        return loaded.error();
    }

    std::array<uint8_t, crypto::kAeadNonceSize> nonce{};
    if (const Status st = crypto::randomBytes(nonce); !st.ok()) return st;

    auto ct = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, kek.view(), nonce, aad_, raw_master_key);
    if (!ct.ok()) return ct.error();

    std::vector<uint8_t> wrapped;
    wrapped.reserve(nonce.size() + ct.value().size());
    wrapped.insert(wrapped.end(), nonce.begin(), nonce.end());
    wrapped.insert(wrapped.end(), ct.value().begin(), ct.value().end());
    return wrapped;
}

Result<crypto::SecretBytes> PlatformVaultKeyPort::unwrapKey(ByteView wrapped_key) {
    if (wrapped_key.size() != kWrappedMasterKeySize) {
        return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: invalid wrapped key length");
    }
    auto loaded = crypto::PlatformSecretStore::loadSecret(kPlatformServiceName, account_, metadata_dir_);
    if (!loaded.ok()) {
        return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: platform secret unavailable");
    }
    if (loaded.value().size() != kPlatformKeyPortBlobSize ||
        std::memcmp(loaded.value().data(), kPlatformKeyPortMagic, sizeof(kPlatformKeyPortMagic)) != 0) {
        return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: corrupted platform secret");
    }
    const ByteView kek_view = loaded.value().view().subspan(16, crypto::kAeadKeySize);
    return crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, kek_view,
                            wrapped_key.subspan(0, crypto::kAeadNonceSize), aad_,
                            wrapped_key.subspan(crypto::kAeadNonceSize));
}

Result<uint64_t> PlatformVaultKeyPort::readEpoch() {
    auto loaded = crypto::PlatformSecretStore::loadSecret(kPlatformServiceName, account_, metadata_dir_);
    if (!loaded.ok()) return loaded.error();
    if (loaded.value().size() != kPlatformKeyPortBlobSize ||
        std::memcmp(loaded.value().data(), kPlatformKeyPortMagic, sizeof(kPlatformKeyPortMagic)) != 0) {
        return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: corrupted platform secret");
    }
    return readBe64(loaded.value().view().subspan(8, 8));
}

Status PlatformVaultKeyPort::writeEpoch(uint64_t epoch) {
    crypto::SecretBytes kek;
    auto loaded = crypto::PlatformSecretStore::loadSecret(kPlatformServiceName, account_, metadata_dir_);
    if (loaded.ok()) {
        if (loaded.value().size() != kPlatformKeyPortBlobSize ||
            std::memcmp(loaded.value().data(), kPlatformKeyPortMagic, sizeof(kPlatformKeyPortMagic)) != 0) {
            return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: corrupted platform secret");
        }
        const uint64_t current = readBe64(loaded.value().view().subspan(8, 8));
        if (epoch < current) {
            return makeError(ErrorCode::VerificationFailed, "PlatformVaultKeyPort: epoch rollback rejected");
        }
        kek = crypto::SecretBytes(loaded.value().view().subspan(16, crypto::kAeadKeySize));
    } else if (loaded.error().code == ErrorCode::NotFound) {
        auto fresh_kek = crypto::randomSecret(crypto::kAeadKeySize);
        if (!fresh_kek.ok()) return fresh_kek.error();
        kek = std::move(fresh_kek.value());
    } else {
        return loaded.error();
    }

    crypto::SecretBytes blob(kPlatformKeyPortBlobSize);
    auto dst = blob.mutableView();
    size_t pos = 0;
    writeBytes(dst, pos, kPlatformKeyPortMagic);
    writeBe64(dst, pos, epoch);
    writeBytes(dst, pos, kek.view());
    return crypto::PlatformSecretStore::storeSecret(kPlatformServiceName, account_, metadata_dir_, blob.view());
}

Status PlatformVaultKeyPort::destroyKey() {
    return crypto::PlatformSecretStore::deleteSecret(kPlatformServiceName, account_, metadata_dir_);
}

// =================================================================================================
// Base32, RFC 6238 TOTP, otpauth:// URI
// =================================================================================================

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
    buffer = 0;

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
        auto h = hmacSha1Compute(secret, counter_be);
        std::memcpy(mac, h.data(), h.size());
        crypto::secureZero(h.data(), h.size());
        digest_len = 20;
    } else {
        const mbedtls_md_type_t md_type = (algorithm == TotpAlgorithm::Sha256) ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA512;
        digest_len = (algorithm == TotpAlgorithm::Sha256) ? 32 : 64;
        const mbedtls_md_info_t* info = mbedtls_md_info_from_type(md_type);
        if (info == nullptr) {
            crypto::secureZero(counter_be, sizeof(counter_be));
            return makeError(ErrorCode::Internal, "generateTotp: unsupported MD algorithm");
        }
        const int rc = mbedtls_md_hmac(info, secret.data(), secret.size(), counter_be, sizeof(counter_be), mac);
        if (rc != 0) {
            crypto::secureZero(counter_be, sizeof(counter_be));
            crypto::secureZero(mac, sizeof(mac));
            return makeError(ErrorCode::Internal, "generateTotp: HMAC failed");
        }
    }
    crypto::secureZero(counter_be, sizeof(counter_be));

    const size_t offset = static_cast<size_t>(mac[digest_len - 1] & 0x0F);
    uint32_t bin_code =
        ((static_cast<uint32_t>(mac[offset]) & 0x7Fu) << 24) |
        (static_cast<uint32_t>(mac[offset + 1]) << 16) |
        (static_cast<uint32_t>(mac[offset + 2]) << 8) |
        static_cast<uint32_t>(mac[offset + 3]);
    crypto::secureZero(mac, sizeof(mac));

    uint32_t mod = 1;
    for (uint8_t i = 0; i < digits; ++i) mod *= 10;
    uint32_t v = bin_code % mod;
    crypto::secureZero(&bin_code, sizeof(bin_code));

    std::string code(digits, '0');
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
    if (entry.account.empty()) {
        return makeError(ErrorCode::Format, "parseOtpAuthUri: empty account");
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
        std::string& val = val_res.value();

        if (key == "secret") {
            auto sec = decodeBase32Secret(val);
            crypto::secureZero(val.data(), val.size());
            if (!sec.ok()) return sec.error();
            entry.secret = std::move(sec.value());
            has_secret = true;
        } else if (key == "issuer") {
            if (val.empty() || !isSafeLabelText(val)) {
                crypto::secureZero(val.data(), val.size());
                return makeError(ErrorCode::Format, "parseOtpAuthUri: invalid issuer");
            }
            entry.issuer = val;
            crypto::secureZero(val.data(), val.size());
        } else if (key == "algorithm") {
            const std::string up = toUpperAscii(val);
            crypto::secureZero(val.data(), val.size());
            if (up == "SHA1") entry.algorithm = TotpAlgorithm::Sha1;
            else if (up == "SHA256") entry.algorithm = TotpAlgorithm::Sha256;
            else if (up == "SHA512") entry.algorithm = TotpAlgorithm::Sha512;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: unsupported algorithm");
        } else if (key == "digits") {
            const std::string digits_copy = val;
            crypto::secureZero(val.data(), val.size());
            if (digits_copy == "6") entry.digits = 6;
            else if (digits_copy == "7") entry.digits = 7;
            else if (digits_copy == "8") entry.digits = 8;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: digits must be 6..8");
        } else if (key == "period") {
            const std::string period_copy = val;
            crypto::secureZero(val.data(), val.size());
            if (period_copy == "30") entry.period = 30;
            else if (period_copy == "60") entry.period = 60;
            else return makeError(ErrorCode::Format, "parseOtpAuthUri: period must be 30 or 60");
        } else {
            crypto::secureZero(val.data(), val.size());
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

    const std::string enc_issuer  = entry.issuer.empty() ? std::string{} : percentEncode(entry.issuer);
    const std::string enc_account = percentEncode(entry.account);
    const std::string digits_str  = std::to_string(entry.digits);
    const std::string period_str  = std::to_string(entry.period);
    const std::string_view alg_sv = totpAlgorithmName(entry.algorithm);

    std::string b32 = encodeBase32Secret(entry.secret.view());

    size_t exact_len = 15 + enc_account.size() + 8 + b32.size() + 11 + alg_sv.size() +
                       8 + digits_str.size() + 8 + period_str.size();
    if (!entry.issuer.empty()) {
        exact_len += enc_issuer.size() + 1 + 8 + enc_issuer.size();
    }

    std::string uri;
    uri.reserve(exact_len);
    uri.append("otpauth://totp/");

    if (!entry.issuer.empty()) {
        uri.append(enc_issuer);
        uri.push_back(':');
        uri.append(enc_account);
        uri.append("?secret=");
        uri.append(b32);
        uri.append("&issuer=");
        uri.append(enc_issuer);
    } else {
        uri.append(enc_account);
        uri.append("?secret=");
        uri.append(b32);
    }

    crypto::secureZero(b32.data(), b32.size());

    uri.append("&algorithm=");
    uri.append(alg_sv);
    uri.append("&digits=");
    uri.append(digits_str);
    uri.append("&period=");
    uri.append(period_str);

    if (uri.size() > 2048) {
        crypto::secureZero(uri.data(), uri.size());
        return makeError(ErrorCode::InvalidArgument, "formatOtpAuthUri: URI exceeds 2048 bytes");
    }
    return uri;
}

// =================================================================================================
// TotpVault (C-05, C-08, H-10, M-11, M-12, L-23, L-25)
// =================================================================================================

TotpVault::TotpVault(std::string vault_path, VaultOptions options)
    : vault_path_(std::move(vault_path)),
      options_(options),
      argon2_mem_kib_(options.argon2_mem_kib),
      argon2_iterations_(options.argon2_iterations),
      argon2_parallelism_(options.argon2_parallelism),
      boot_steady_(std::chrono::steady_clock::now()),
      boot_sys_ms_(systemUnixTimeMs()) {
    if (options_.backoff_key_port == nullptr && !options_.allow_pin_only_for_tests) {
        default_key_port_ = std::make_unique<PlatformVaultKeyPort>(vault_path_);
    }
}

TotpVault::~TotpVault() {
    lock();
}

VaultKeyPort* TotpVault::activeBackoffPort() const noexcept {
    return (options_.backoff_key_port != nullptr) ? options_.backoff_key_port : default_key_port_.get();
}

bool TotpVault::hasHardwareUnlock() const noexcept {
    return (mode_ == UnlockMode::Hardware || mode_ == UnlockMode::PinAndHardware) && !wrapped_key_.empty();
}

uint64_t TotpVault::computeBackoffMs(uint32_t failed_attempts) noexcept {
    if (failed_attempts == 0) return 0;
    const uint32_t shift = std::min<uint32_t>(failed_attempts - 1, 16);
    const uint64_t ms = 1000ull << shift;
    return std::min<uint64_t>(ms, kMaxBackoffMs);
}

Result<uint64_t> TotpVault::resolveMonotonicNowMs(uint64_t caller_now_ms, uint64_t persisted_max_seen_ms,
                                                  uint64_t lockout_until_ms) {
    const uint64_t prev_max = std::max(last_attempt_ms_, persisted_max_seen_ms);
    if (options_.allow_fast_kdf_for_tests) {
        if (caller_now_ms < prev_max) {
            if (prev_max < lockout_until_ms || caller_now_ms < lockout_until_ms) {
                return makeError(ErrorCode::Busy, "TotpVault: PIN locked out (clock rewind rejected)");
            }
            return makeError(ErrorCode::InvalidArgument, "TotpVault: non-monotonic unlock timestamp rejected");
        }
        return caller_now_ms;
    }

    const auto steady_now = std::chrono::steady_clock::now();
    const uint64_t boot_delta =
        (steady_now > boot_steady_)
            ? static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(steady_now - boot_steady_).count())
            : 0ull;
    const uint64_t mono_wall_ms =
        (boot_sys_ms_ > std::numeric_limits<uint64_t>::max() - boot_delta)
            ? std::numeric_limits<uint64_t>::max()
            : (boot_sys_ms_ + boot_delta);
    const uint64_t sys_ms = systemUnixTimeMs();

    uint64_t disk_mono_ms = 0;
    if (!has_disk_anchor_ && persisted_max_seen_ms > std::max(sys_ms, mono_wall_ms)) {
        has_disk_anchor_    = true;
        disk_anchor_ms_     = persisted_max_seen_ms;
        disk_anchor_steady_ = steady_now;
    }
    if (has_disk_anchor_) {
        const uint64_t d_delta =
            (steady_now > disk_anchor_steady_)
                ? static_cast<uint64_t>(
                      std::chrono::duration_cast<std::chrono::milliseconds>(steady_now - disk_anchor_steady_).count())
                : 0ull;
        disk_mono_ms = (disk_anchor_ms_ > std::numeric_limits<uint64_t>::max() - d_delta)
                           ? std::numeric_limits<uint64_t>::max()
                           : (disk_anchor_ms_ + d_delta);
    }

    return std::max({sys_ms, mono_wall_ms, disk_mono_ms, last_attempt_ms_});
}

void TotpVault::lock() noexcept {
    entries_.clear();   // destruktor kazdeho TotpEntry vynuluje SecretBytes
    master_key_ = crypto::SecretBytes{};
    if (!pin_wrapped_mk_.empty()) {
        crypto::secureZero(pin_wrapped_mk_.data(), pin_wrapped_mk_.size());
        pin_wrapped_mk_.clear();
    }
    unlocked_ = false;
}

Status TotpVault::resetVault() {
    lock();
    crypto::secureZero(salt_.data(), salt_.size());
    salt_.fill(0);
    if (!wrapped_key_.empty()) {
        crypto::secureZero(wrapped_key_.data(), wrapped_key_.size());
        wrapped_key_.clear();
    }
    if (!backoff_wrapped_key_.empty()) {
        crypto::secureZero(backoff_wrapped_key_.data(), backoff_wrapped_key_.size());
        backoff_wrapped_key_.clear();
    }
    failed_attempts_         = 0;
    lockout_until_ms_        = 0;
    max_seen_now_ms_         = 0;
    last_attempt_ms_         = 0;
    has_disk_anchor_         = false;
    disk_anchor_ms_          = 0;
    has_verify_window_       = false;
    verify_window_id_        = 0;
    verify_failed_in_window_ = 0;
    vault_flags_             = 0;
    mode_                    = UnlockMode::None;

    Status st_key = okStatus();
    if (VaultKeyPort* bport = activeBackoffPort(); bport != nullptr) {
        st_key = bport->destroyKey();
    }
    const Status st_vault = secureWipeAndRemoveFile(vault_path_);
    const Status st_kp    = secureWipeAndRemoveFile(vault_path_ + ".keyport");
    if (!st_key.ok()) return st_key;
    if (!st_vault.ok()) return st_vault;
    return st_kp;
}

Status TotpVault::createWithPin(std::string_view pin) {
    if (!isValidPin(pin)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: PIN must be 6..32 digits");
    }
    auto argon2_res = resolveCreateArgon2Params(options_);
    if (!argon2_res.ok()) return argon2_res.error();

    std::error_code ec;
    if (std::filesystem::exists(vault_path_, ec)) {
        return makeError(ErrorCode::Busy, "TotpVault: vault already exists; call resetVault first");
    }
    if (const Status dir_st = ensureParentDirectoryExists(vault_path_); !dir_st.ok()) {
        return dir_st;
    }

    lock();
    if (const Status st = crypto::randomBytes(salt_); !st.ok()) return st;

    auto mk_res = crypto::randomSecret(crypto::kAeadKeySize);
    if (!mk_res.ok()) return mk_res.error();

    auto pin_key_res = derivePinArgon2Key(pin, salt_, argon2_res.value());
    if (!pin_key_res.ok()) return pin_key_res.error();

    VaultKeyPort* bport = activeBackoffPort();
    bool cleanup_default_port_on_error = false;
    std::vector<uint8_t> pin_wrapped_mk;
    uint8_t flags = 0;

    if (bport != nullptr) {
        if (default_key_port_ != nullptr) {
            const auto pre_ep = default_key_port_->readEpoch();
            cleanup_default_port_on_error = (!pre_ep.ok() && pre_ep.error().code == ErrorCode::NotFound);
        }
        auto root_hw = crypto::randomSecret(crypto::kAeadKeySize);
        if (!root_hw.ok()) return root_hw.error();

        auto bw = bport->wrapKey(root_hw.value().view());
        if (!bw.ok()) return bw.error();
        if (bw.value().empty() || bw.value().size() > 65535) {
            if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
            return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped hardware secret");
        }

        auto hw_secrets = deriveSecretsFromRootHw(salt_, root_hw.value().view());
        if (!hw_secrets.ok()) {
            if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
            return hw_secrets.error();
        }
        auto kek_res = derivePinWrappingKek(salt_, pin_key_res.value().view(), &hw_secrets.value().k_hw);
        if (!kek_res.ok()) {
            if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
            return kek_res.error();
        }
        auto wmk_res = wrapMasterKeyWithKek(kek_res.value().view(), mk_res.value().view());
        if (!wmk_res.ok()) {
            if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
            return wmk_res.error();
        }
        backoff_wrapped_key_ = std::move(bw.value());
        pin_wrapped_mk       = std::move(wmk_res.value());
    } else if (options_.allow_pin_only_for_tests) {
        flags |= kVaultFlagPinOnlyTest;
        auto test_root = crypto::randomSecret(crypto::kAeadKeySize);
        if (!test_root.ok()) return test_root.error();
        backoff_wrapped_key_.assign(test_root.value().view().begin(), test_root.value().view().end());

        auto kek_res = derivePinWrappingKek(salt_, pin_key_res.value().view(), nullptr);
        if (!kek_res.ok()) return kek_res.error();
        auto wmk_res = wrapMasterKeyWithKek(kek_res.value().view(), mk_res.value().view());
        if (!wmk_res.ok()) return wmk_res.error();
        pin_wrapped_mk = std::move(wmk_res.value());
    } else {
        return makeError(ErrorCode::Internal, "TotpVault: missing hardware/platform key port");
    }

    mode_                    = UnlockMode::Pin;
    argon2_mem_kib_          = argon2_res.value().mem_kib;
    argon2_iterations_       = argon2_res.value().iterations;
    argon2_parallelism_      = argon2_res.value().parallelism;
    vault_flags_             = flags;
    pin_wrapped_mk_          = std::move(pin_wrapped_mk);
    wrapped_key_.clear();
    failed_attempts_         = 0;
    lockout_until_ms_        = 0;
    max_seen_now_ms_         = 0;
    last_attempt_ms_         = 0;
    has_verify_window_       = false;
    verify_window_id_        = 0;
    verify_failed_in_window_ = 0;
    master_key_              = std::move(mk_res.value());
    unlocked_                = true;

    const Status st = serializeAndSaveLocked();
    if (!st.ok()) {
        if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
        lock();
    }
    return st;
}

Status TotpVault::createWithHardwareKey(VaultKeyPort& key_port) {
    if (!isAllowedKdfIterations(options_.pin_kdf_iterations, options_.allow_fast_kdf_for_tests)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: kdf iterations out of allowed bounds");
    }
    std::error_code ec;
    if (std::filesystem::exists(vault_path_, ec)) {
        return makeError(ErrorCode::Busy, "TotpVault: vault already exists; call resetVault first");
    }
    if (const Status dir_st = ensureParentDirectoryExists(vault_path_); !dir_st.ok()) {
        return dir_st;
    }

    lock();
    if (const Status st = crypto::randomBytes(salt_); !st.ok()) return st;

    auto raw_key = crypto::randomSecret(crypto::kAeadKeySize);
    if (!raw_key.ok()) return raw_key.error();
    auto wrapped = key_port.wrapKey(raw_key.value().view());
    if (!wrapped.ok()) return wrapped.error();
    if (wrapped.value().empty() || wrapped.value().size() > 65535) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped key length");
    }

    VaultKeyPort* bport = activeBackoffPort();
    bool cleanup_default_port_on_error = false;
    uint8_t flags = 0;
    if (bport != nullptr) {
        if (default_key_port_ != nullptr) {
            const auto pre_ep = default_key_port_->readEpoch();
            cleanup_default_port_on_error = (!pre_ep.ok() && pre_ep.error().code == ErrorCode::NotFound);
        }
        auto bkey = crypto::randomSecret(crypto::kAeadKeySize);
        if (!bkey.ok()) return bkey.error();
        auto bw = bport->wrapKey(bkey.value().view());
        if (!bw.ok()) return bw.error();
        if (bw.value().empty() || bw.value().size() > 65535) {
            if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
            return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped backoff key");
        }
        backoff_wrapped_key_ = std::move(bw.value());
    } else if (options_.allow_pin_only_for_tests) {
        flags |= kVaultFlagPinOnlyTest;
        auto test_root = crypto::randomSecret(crypto::kAeadKeySize);
        if (!test_root.ok()) return test_root.error();
        backoff_wrapped_key_.assign(test_root.value().view().begin(), test_root.value().view().end());
    } else {
        return makeError(ErrorCode::Internal, "TotpVault: missing hardware/platform key port");
    }

    mode_                    = UnlockMode::Hardware;
    argon2_mem_kib_          = kDefaultVaultArgon2MemKib;
    argon2_iterations_       = kDefaultVaultArgon2Iterations;
    argon2_parallelism_      = kDefaultVaultArgon2Parallelism;
    vault_flags_             = flags;
    pin_wrapped_mk_.clear();
    wrapped_key_             = std::move(wrapped.value());
    failed_attempts_         = 0;
    lockout_until_ms_        = 0;
    max_seen_now_ms_         = 0;
    last_attempt_ms_         = 0;
    has_verify_window_       = false;
    verify_window_id_        = 0;
    verify_failed_in_window_ = 0;
    master_key_              = std::move(raw_key.value());
    unlocked_                = true;

    const Status st = serializeAndSaveLocked();
    if (!st.ok()) {
        if (cleanup_default_port_on_error) (void)default_key_port_->destroyKey();
        lock();
    }
    return st;
}

Status TotpVault::enableHardwareUnlock(VaultKeyPort& key_port) {
    if (!unlocked_ || master_key_.size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    }
    auto wrapped = key_port.wrapKey(master_key_.view());
    if (!wrapped.ok()) return wrapped.error();
    if (wrapped.value().empty() || wrapped.value().size() > 65535) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: invalid wrapped key length");
    }

    const UnlockMode prev_mode       = mode_;
    std::vector<uint8_t> prev_wrap   = std::move(wrapped_key_);
    wrapped_key_                     = std::move(wrapped.value());
    if (mode_ == UnlockMode::Pin) {
        mode_ = UnlockMode::PinAndHardware;
    } else if (mode_ != UnlockMode::PinAndHardware) {
        mode_ = UnlockMode::Hardware;
    }

    const Status st = serializeAndSaveLocked();
    if (!st.ok()) {
        mode_        = prev_mode;
        wrapped_key_ = std::move(prev_wrap);
    }
    return st;
}

Status TotpVault::unlockWithPinNow(std::string_view pin) {
    return unlockWithPin(pin, systemUnixTimeMs());
}

Status TotpVault::unlockWithPin(std::string_view pin, uint64_t now_ms) {
    if (!isValidPin(pin)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: PIN must be 6..32 digits");
    }
    lock();
    auto file_res = readFileBytes(vault_path_);
    if (!file_res.ok()) return file_res.error();
    auto parsed_res = parseVaultFile(file_res.value(), options_.allow_fast_kdf_for_tests,
                                     options_.allow_pin_only_for_tests);
    if (!parsed_res.ok()) return parsed_res.error();
    ParsedVaultFile f = std::move(parsed_res.value());

    if (f.mode != static_cast<uint8_t>(UnlockMode::Pin) &&
        f.mode != static_cast<uint8_t>(UnlockMode::PinAndHardware)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: vault is not PIN-protected");
    }
    if (f.pin_wrapped_mk.size() != kWrappedMasterKeySize) {
        return makeError(ErrorCode::Format, "TotpVault: invalid PIN-wrapped master key length");
    }

    VaultKeyPort* bport = activeBackoffPort();
    auto ep_state_res = verifyVaultEpoch(f, bport, options_.allow_pin_only_for_tests);
    if (!ep_state_res.ok()) return ep_state_res.error();
    const EpochVerifyState ep_state = ep_state_res.value();

    auto hw_secrets_res = unwrapVaultHardwareSecrets(f, bport, options_.allow_pin_only_for_tests);
    if (!hw_secrets_res.ok()) return hw_secrets_res.error();
    const DerivedHardwareSecrets& hw_secrets = hw_secrets_res.value();

    // Overime integritu hlavicky, backoff poli a monotonni epochy pred KDF.
    auto expected_mac = computeBackoffMacWithKey(f, hw_secrets.k_mac.view());
    if (!expected_mac.ok()) return expected_mac.error();
    if (!crypto::constantTimeEqual(expected_mac.value(), f.backoff_mac)) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: backoff header integrity check failed");
    }

    failed_attempts_  = f.failed_attempts;
    lockout_until_ms_ = f.lockout_until_ms;
    max_seen_now_ms_  = f.max_seen_now_ms;

    auto eff_now_res = resolveMonotonicNowMs(now_ms, f.max_seen_now_ms, f.lockout_until_ms);
    if (!eff_now_res.ok()) return eff_now_res.error();
    const uint64_t effective_now_ms = eff_now_res.value();

    if (effective_now_ms < f.lockout_until_ms) {
        last_attempt_ms_ = std::max(last_attempt_ms_, effective_now_ms);
        return makeError(ErrorCode::Busy, "TotpVault: PIN locked out (exponential backoff)");
    }

    // M-11 (Persist-Before-KDF): pred Argon2id a AEAD okamzite navysime a ulozime failed_attempts + 1 a lockout_until_ms.
    // Pri chybe I/O nebo zapisu epochy selzeme fail-closed BEZ spusteni KDF.
    ParsedVaultFile pre_kdf = f;
    pre_kdf.failed_attempts = (f.failed_attempts == std::numeric_limits<uint32_t>::max())
                                  ? f.failed_attempts
                                  : (f.failed_attempts + 1);
    const uint64_t backoff = computeBackoffMs(pre_kdf.failed_attempts);
    pre_kdf.lockout_until_ms = (effective_now_ms > std::numeric_limits<uint64_t>::max() - backoff)
                                   ? std::numeric_limits<uint64_t>::max()
                                   : (effective_now_ms + backoff);
    pre_kdf.max_seen_now_ms = std::max(f.max_seen_now_ms, effective_now_ms);

    if (ep_state.has_epoch && !ep_state.needs_epoch_heal) {
        if (ep_state.hw_epoch == std::numeric_limits<uint64_t>::max()) {
            return makeError(ErrorCode::Internal, "TotpVault: monotonic epoch overflow");
        }
        pre_kdf.file_epoch = ep_state.hw_epoch + 1;
        pre_kdf.flags      = static_cast<uint8_t>(pre_kdf.flags | kVaultFlagHasEpoch);
    }

    auto pre_mac = computeBackoffMacWithKey(pre_kdf, hw_secrets.k_mac.view());
    if (!pre_mac.ok()) return pre_mac.error();
    pre_kdf.backoff_mac = pre_mac.value();

    if (const Status io_st = io::writePrivateFile(vault_path_, encodeVaultFile(pre_kdf)); !io_st.ok()) {
        return io_st;
    }
    if (ep_state.has_epoch && !ep_state.needs_epoch_heal) {
        if (const Status ep_st = bport->writeEpoch(pre_kdf.file_epoch); !ep_st.ok()) {
            return ep_st;
        }
    }

    failed_attempts_  = pre_kdf.failed_attempts;
    lockout_until_ms_ = pre_kdf.lockout_until_ms;
    max_seen_now_ms_  = pre_kdf.max_seen_now_ms;
    last_attempt_ms_  = pre_kdf.max_seen_now_ms;

    // Argon2id(PIN, salt) + kombinace s K_hw pres HKDF-SHA256 (C-05).
    const Argon2idParams kdf_params{f.argon2_mem_kib, f.argon2_iterations, f.argon2_parallelism};
    auto pin_key_res = derivePinArgon2Key(pin, f.salt, kdf_params);
    if (!pin_key_res.ok()) return pin_key_res.error();

    const crypto::SecretBytes* opt_khw =
        ((f.flags & kVaultFlagPinOnlyTest) != 0) ? nullptr : &hw_secrets.k_hw;
    auto kek_res = derivePinWrappingKek(f.salt, pin_key_res.value().view(), opt_khw);
    if (!kek_res.ok()) return kek_res.error();

    auto mk_res = unwrapMasterKeyWithKek(kek_res.value().view(), f.pin_wrapped_mk);
    if (!mk_res.ok()) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: wrong PIN");
    }

    const auto aad = buildVaultAad(f);
    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, mk_res.value().view(), f.nonce, aad, f.ciphertext);
    if (!pt_res.ok()) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault payload authentication failed");
    }

    auto entries_res = deserializeEntries(pt_res.value().view());
    if (!entries_res.ok()) return entries_res.error();

    // H-10: Po uspesne AEAD autentizaci payloadu ihned uzdravime hw_epoch na N + 1, pokud slo o preruseny commit!
    if (ep_state.has_epoch && ep_state.needs_epoch_heal) {
        if (const Status heal_st = bport->writeEpoch(pre_kdf.file_epoch); !heal_st.ok()) {
            return heal_st;
        }
    }

    // Reset failed_attempts = 0 na disku pod aktualni epochou.
    ParsedVaultFile clean_f  = pre_kdf;
    clean_f.failed_attempts  = 0;
    clean_f.lockout_until_ms = 0;
    auto clean_mac = computeBackoffMacWithKey(clean_f, hw_secrets.k_mac.view());
    if (!clean_mac.ok()) return clean_mac.error();
    clean_f.backoff_mac = clean_mac.value();
    if (const Status clean_io = io::writePrivateFile(vault_path_, encodeVaultFile(clean_f)); !clean_io.ok()) {
        return clean_io;
    }

    mode_                    = static_cast<UnlockMode>(f.mode);
    argon2_mem_kib_          = f.argon2_mem_kib;
    argon2_iterations_       = f.argon2_iterations;
    argon2_parallelism_      = f.argon2_parallelism;
    vault_flags_             = static_cast<uint8_t>(f.flags & kVaultFlagPinOnlyTest);
    salt_                    = f.salt;
    pin_wrapped_mk_          = std::move(f.pin_wrapped_mk);
    wrapped_key_             = std::move(f.wrapped_key);
    backoff_wrapped_key_     = std::move(f.backoff_wrapped_key);
    failed_attempts_         = 0;
    lockout_until_ms_        = 0;
    max_seen_now_ms_         = clean_f.max_seen_now_ms;
    has_verify_window_       = false;
    verify_window_id_        = 0;
    verify_failed_in_window_ = 0;
    master_key_              = std::move(mk_res.value());
    entries_                 = std::move(entries_res.value());
    unlocked_                = true;
    return okStatus();
}

Status TotpVault::unlockWithHardwareKey(VaultKeyPort& key_port) {
    lock();
    auto file_res = readFileBytes(vault_path_);
    if (!file_res.ok()) return file_res.error();
    auto parsed_res = parseVaultFile(file_res.value(), options_.allow_fast_kdf_for_tests,
                                     options_.allow_pin_only_for_tests);
    if (!parsed_res.ok()) return parsed_res.error();
    ParsedVaultFile f = std::move(parsed_res.value());

    if ((f.mode != static_cast<uint8_t>(UnlockMode::Hardware) &&
         f.mode != static_cast<uint8_t>(UnlockMode::PinAndHardware)) ||
        f.wrapped_key.empty()) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: vault is not hardware-key protected");
    }

    VaultKeyPort* bport = activeBackoffPort();
    auto ep_state_res = verifyVaultEpoch(f, bport, options_.allow_pin_only_for_tests);
    if (!ep_state_res.ok()) return ep_state_res.error();
    const EpochVerifyState ep_state = ep_state_res.value();

    auto hw_secrets_res = unwrapVaultHardwareSecrets(f, bport, options_.allow_pin_only_for_tests);
    if (!hw_secrets_res.ok()) return hw_secrets_res.error();

    auto expected_mac = computeBackoffMacWithKey(f, hw_secrets_res.value().k_mac.view());
    if (!expected_mac.ok()) return expected_mac.error();
    if (!crypto::constantTimeEqual(expected_mac.value(), f.backoff_mac)) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: header integrity check failed");
    }

    auto key_res = key_port.unwrapKey(f.wrapped_key);
    if (!key_res.ok()) return key_res.error();
    if (key_res.value().size() != crypto::kAeadKeySize) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: unwrapped key has invalid length");
    }

    const auto aad = buildVaultAad(f);
    auto pt_res = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key_res.value().view(), f.nonce, aad, f.ciphertext);
    if (!pt_res.ok()) return makeError(ErrorCode::VerificationFailed, "TotpVault: decryption failed");

    auto entries_res = deserializeEntries(pt_res.value().view());
    if (!entries_res.ok()) return entries_res.error();

    // H-10: Po uspesne AEAD autentizaci ihned uzdravime hw_epoch na N + 1 pri prerusenem commitu!
    if (ep_state.has_epoch && ep_state.needs_epoch_heal) {
        if (const Status heal_st = bport->writeEpoch(f.file_epoch); !heal_st.ok()) {
            return heal_st;
        }
    }

    mode_                    = static_cast<UnlockMode>(f.mode);
    argon2_mem_kib_          = f.argon2_mem_kib;
    argon2_iterations_       = f.argon2_iterations;
    argon2_parallelism_      = f.argon2_parallelism;
    vault_flags_             = static_cast<uint8_t>(f.flags & kVaultFlagPinOnlyTest);
    salt_                    = f.salt;
    pin_wrapped_mk_          = std::move(f.pin_wrapped_mk);
    wrapped_key_             = std::move(f.wrapped_key);
    backoff_wrapped_key_     = std::move(f.backoff_wrapped_key);
    failed_attempts_         = 0;
    lockout_until_ms_        = 0;
    max_seen_now_ms_         = f.max_seen_now_ms;
    has_verify_window_       = false;
    verify_window_id_        = 0;
    verify_failed_in_window_ = 0;
    master_key_              = std::move(key_res.value());
    entries_                 = std::move(entries_res.value());
    unlocked_                = true;
    return okStatus();
}

Result<TotpEntryInfo> TotpVault::addOrDeduplicateEntry(TotpEntry entry) {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    if (const Status st = validateVaultEntry(entry); !st.ok()) return st;

    // L-25: Cista deduplikace identickych polozek (podle id i podle (issuer, account, algorithm, digits, period, secret)).
    for (const auto& existing : entries_) {
        if (isSameTotpCredential(existing, entry)) {
            return TotpEntryInfo{existing.id, existing.issuer, existing.account,
                                 existing.algorithm, existing.digits, existing.period};
        }
    }

    if (entries_.size() >= kMaxVaultEntries) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: max 1024 entries exceeded");
    }
    const TotpEntryInfo info{entry.id, entry.issuer, entry.account, entry.algorithm, entry.digits, entry.period};
    entries_.push_back(std::move(entry));
    return info;
}

Status TotpVault::addEntry(TotpEntry entry) {
    auto res = addOrDeduplicateEntry(std::move(entry));
    if (!res.ok()) return res.error();
    return okStatus();
}

Result<TotpEntryInfo> TotpVault::importUri(std::string_view otpauth_uri) {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    auto parsed = parseOtpAuthUri(otpauth_uri);
    if (!parsed.ok()) return parsed.error();
    return addOrDeduplicateEntry(parsed.take());
}

Result<TotpImportStats> TotpVault::importEntries(const std::vector<TotpEntry>& imported) {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");

    // 1. Transakcni validace VSECH prichozich polozek pred jakoukoli mutaci RAM (L-25).
    for (const auto& entry : imported) {
        if (const Status st = validateVaultEntry(entry); !st.ok()) return st;
    }

    // 2. Deduplikace vuci existujicim polozkam trezoru i uvnitr importovane davky.
    TotpImportStats stats;
    std::vector<TotpEntry> staged;
    staged.reserve(imported.size());

    for (const auto& entry : imported) {
        bool duplicate = false;
        for (const auto& existing : entries_) {
            if (isSameTotpCredential(existing, entry)) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            for (const auto& s : staged) {
                if (isSameTotpCredential(s, entry)) {
                    duplicate = true;
                    break;
                }
            }
        }
        if (duplicate) {
            ++stats.skipped_duplicates;
        } else {
            staged.push_back(cloneTotpEntry(entry));
            ++stats.added;
        }
    }

    // 3. Kontrola celkove kapacity <= kMaxVaultEntries PRED mutaci entries_ v RAM.
    if (entries_.size() + staged.size() > kMaxVaultEntries) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: import exceeds max 1024 entries");
    }

    // 4. Atomicke pripojeni do entries_ v RAM.
    entries_.reserve(entries_.size() + staged.size());
    for (auto& item : staged) {
        entries_.push_back(std::move(item));
    }
    return stats;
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
        out.push_back(cloneTotpEntry(e));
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

Result<bool> TotpVault::verifyCodeAt(const TotpEntryId* optional_id, std::string_view code6,
                                     uint64_t unix_time_sec) const {
    if (!isValidCode6(code6)) {
        return makeError(ErrorCode::InvalidArgument, "TotpVault: code6 must be exactly 6 ASCII digits");
    }
    if (!unlocked_) {
        return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    }

    // M-12: Zakaz wildcard skenovani vsech polozek, pokud trezor neobsahuje prave 1 polozku.
    const TotpEntry* target = nullptr;
    if (optional_id != nullptr) {
        for (const auto& e : entries_) {
            if (e.id == *optional_id) {
                target = &e;
                break;
            }
        }
        if (target == nullptr) {
            return makeError(ErrorCode::NotFound, "TotpVault: entry not found");
        }
    } else {
        if (entries_.size() != 1) {
            return makeError(ErrorCode::InvalidArgument,
                             "TotpVault: explicit entry_id required unless vault contains a single entry");
        }
        target = &entries_[0];
    }

    // M-12: Rate-limit max 5 chybnych verifyCode* pokusu na 30s TOTP krok.
    const uint64_t step_id = unix_time_sec / 30ull;
    const auto steady_now  = std::chrono::steady_clock::now();
    if (!has_verify_window_) {
        has_verify_window_       = true;
        verify_window_id_        = step_id;
        verify_failed_in_window_ = 0;
    } else if (step_id < verify_window_id_) {
        return makeError(ErrorCode::Busy, "TotpVault: verification timestamp rewind rejected");
    } else if (step_id > verify_window_id_) {
        if (!options_.allow_fast_kdf_for_tests && verify_failed_in_window_ >= kMaxVerifyFailuresPerWindow) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(steady_now - verify_lockout_steady_);
            if (elapsed.count() < 30) {
                return makeError(ErrorCode::Busy, "TotpVault: verification rate limit active for current 30s window");
            }
        }
        verify_window_id_        = step_id;
        verify_failed_in_window_ = 0;
    }

    if (verify_failed_in_window_ >= kMaxVerifyFailuresPerWindow) {
        return makeError(ErrorCode::Busy, "TotpVault: verification rate limit exceeded for 30s window");
    }

    auto generated = generateTotp(*target, unix_time_sec);
    if (!generated.ok()) return generated.error();

    const ByteView expected_bytes(reinterpret_cast<const uint8_t*>(code6.data()), code6.size());
    const ByteView gen_bytes(reinterpret_cast<const uint8_t*>(generated.value().data()), generated.value().size());
    const bool matched = crypto::constantTimeEqual(gen_bytes, expected_bytes);
    crypto::secureZero(generated.value().data(), generated.value().size());

    if (!matched) {
        ++verify_failed_in_window_;
        if (verify_failed_in_window_ == kMaxVerifyFailuresPerWindow) {
            verify_lockout_steady_ = steady_now;
        }
    }
    return matched;
}

Result<bool> TotpVault::verifyCurrentCode(const TotpEntryId* optional_id, std::string_view code6) const {
    return verifyCodeAt(optional_id, code6, systemUnixTimeSec());
}

Status TotpVault::save() {
    if (!unlocked_) return makeError(ErrorCode::VerificationFailed, "TotpVault: vault is locked");
    return serializeAndSaveLocked();
}

Status TotpVault::serializeAndSaveLocked() {
    VaultKeyPort* bport = activeBackoffPort();
    std::optional<uint64_t> next_epoch;
    if ((vault_flags_ & kVaultFlagPinOnlyTest) == 0) {
        if (bport == nullptr) {
            return makeError(ErrorCode::Internal, "TotpVault: missing hardware/platform key port");
        }
        auto next_epoch_res = queryEpochForWrite(bport);
        if (!next_epoch_res.ok()) return next_epoch_res.error();
        next_epoch = next_epoch_res.value();
    }

    ParsedVaultFile f;
    f.mode               = static_cast<uint8_t>(mode_);
    f.argon2_mem_kib     = argon2_mem_kib_;
    f.failed_attempts    = failed_attempts_;
    f.lockout_until_ms   = lockout_until_ms_;
    f.argon2_iterations  = argon2_iterations_;
    f.argon2_parallelism = argon2_parallelism_;
    f.flags              = static_cast<uint8_t>(vault_flags_ | (next_epoch.has_value() ? kVaultFlagHasEpoch : 0u));
    f.file_epoch         = next_epoch.value_or(0ull);
    f.max_seen_now_ms    = std::max(max_seen_now_ms_, last_attempt_ms_);
    f.salt               = salt_;
    f.pin_wrapped_mk     = pin_wrapped_mk_;
    f.wrapped_key        = wrapped_key_;
    f.backoff_wrapped_key = backoff_wrapped_key_;
    if (const Status st = crypto::randomBytes(f.nonce); !st.ok()) return st;

    const crypto::SecretBytes plaintext = serializeEntries(entries_);
    const auto aad = buildVaultAad(f);
    auto sealed = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, master_key_.view(), f.nonce, aad, plaintext.view());
    if (!sealed.ok()) return sealed.error();
    f.ciphertext = std::move(sealed.value());

    auto hw_secrets = unwrapVaultHardwareSecrets(f, bport, options_.allow_pin_only_for_tests);
    if (!hw_secrets.ok()) return hw_secrets.error();
    auto mac = computeBackoffMacWithKey(f, hw_secrets.value().k_mac.view());
    if (!mac.ok()) return mac.error();
    f.backoff_mac = mac.value();

    // H-10: Nejdrive atomicky zapis souboru trezoru s epochou N + 1, pote writeEpoch(N + 1).
    if (const Status io_st = io::writePrivateFile(vault_path_, encodeVaultFile(f)); !io_st.ok()) {
        return io_st;
    }
    if (next_epoch.has_value()) {
        if (const Status ep_st = bport->writeEpoch(*next_epoch); !ep_st.ok()) {
            return ep_st;
        }
    }
    max_seen_now_ms_ = f.max_seen_now_ms;
    return okStatus();
}

}  // namespace apchat::totp
