// @component apchat_modules
// @purpose   Implementace QR pozvanek (Crockford Base32, CRC-10, HKDF/AES-256-GCM boxy) a kodu bezpecnosti.
// @depends   core, crypto, ap_codec, ap_secure
// @thread    any
#include <apchat/v2/invite.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>

#include <algorithm>
#include <cstring>

namespace apchat::v2 {
namespace {

constexpr char kCrockfordAlphabet[33] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr char kHexUpper[17]          = "0123456789ABCDEF";
constexpr std::array<uint8_t, 32> kZeroSalt{};

// CRC-10 (ITU-T I.610, polynom 0x233 = x^10 + x^9 + x^5 + x^4 + x + 1, MSB-first).
uint16_t computeCrc10(ByteView data) noexcept {
    uint16_t crc = 0;
    for (const uint8_t b : data) {
        for (int bit = 7; bit >= 0; --bit) {
            const bool msb = ((crc >> 9) & 1u) != 0;
            const bool in  = ((b >> bit) & 1u) != 0;
            crc = static_cast<uint16_t>((crc << 1) & 0x3FFu);
            if (msb ^ in) {
                crc ^= 0x233u;
            }
        }
    }
    return crc;
}

int decodeCrockfordChar(char ch) noexcept {
    if (ch >= 'a' && ch <= 'z') {
        ch = static_cast<char>(ch - 'a' + 'A');
    }
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'H') return 10 + (ch - 'A');
    if (ch == 'J' || ch == 'K') return 18 + (ch - 'J');
    if (ch == 'M' || ch == 'N') return 20 + (ch - 'M');
    if (ch >= 'P' && ch <= 'T') return 22 + (ch - 'P');
    if (ch >= 'V' && ch <= 'Z') return 27 + (ch - 'V');
    // I, L, O, U a vse ostatni je prisne odmitnuto.
    return -1;
}

Status validateBundle(const InviteBundle& bundle) {
    if (bundle.version != 1) {
        return makeError(ErrorCode::Format, "invite: unsupported bundle version");
    }
    if (const auto pk = crypto::p256ParsePublicKey(bundle.user_public_key); !pk.ok()) {
        return makeError(ErrorCode::Format, "invite: invalid P-256 user_public_key");
    }
    if (bundle.signed_device_list.empty() || bundle.signed_device_list.size() > kMaxInviteDeviceListBytes) {
        return makeError(ErrorCode::Format, "invite: invalid signed_device_list size");
    }
    if (bundle.name.size() > kMaxInviteNameBytes || !codec::isValidUtf8(bundle.name) ||
        !isAllowedTextV2(bundle.name, true)) {
        return makeError(ErrorCode::Format, "invite: invalid name");
    }
    return okStatus();
}

Result<std::vector<uint8_t>> sealBoxWithKey(ByteView key, const InviteBundle& bundle) {
    auto plaintext_res = encodeInviteBundle(bundle);
    if (!plaintext_res.ok()) return plaintext_res.error();
    auto& plaintext = plaintext_res.value();

    std::array<uint8_t, crypto::kAeadNonceSize> nonce{};
    if (const Status st = crypto::randomBytes(nonce); !st.ok()) {
        crypto::secureZero(plaintext.data(), plaintext.size());
        return st;
    }

    auto ct = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key, nonce, {}, plaintext);
    crypto::secureZero(plaintext.data(), plaintext.size());
    if (!ct.ok()) return ct.error();

    std::vector<uint8_t> box;
    box.reserve(nonce.size() + ct.value().size());
    box.insert(box.end(), nonce.begin(), nonce.end());
    box.insert(box.end(), ct.value().begin(), ct.value().end());
    if (box.size() > kMaxControlInviteBoxBytes) {
        return makeError(ErrorCode::Format, "invite: encrypted box exceeds 16 KiB control limit");
    }
    return box;
}

Result<InviteBundle> openBoxWithKey(ByteView key, ByteView box) {
    if (box.size() < crypto::kAeadNonceSize + crypto::kAeadTagSize ||
        box.size() > kMaxControlInviteBoxBytes) {
        return makeError(ErrorCode::Format, "invite: box size out of bounds");
    }
    const ByteView nonce = box.subspan(0, crypto::kAeadNonceSize);
    const ByteView ct    = box.subspan(crypto::kAeadNonceSize);

    auto pt = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key, nonce, {}, ct);
    if (!pt.ok()) return pt.error();
    return decodeInviteBundle(pt.value().view());
}

}  // namespace

Result<InviteCode> generateInviteCode() {
    InviteCode code;
    if (const Status st = crypto::randomBytes(code.handle); !st.ok()) return st;
    auto k = crypto::randomSecret(kInviteSecretSize);
    if (!k.ok()) return k.error();
    code.secret_k = std::move(k.value());
    return code;
}

Result<std::string> formatCompactInviteCode(const InviteHandle& handle, ByteView secret_k) {
    if (secret_k.size() != kInviteSecretSize) {
        return makeError(ErrorCode::InvalidArgument, "invite: secret_k must be 16 bytes");
    }

    // Sestavime 24 B suroveho obsahu (h || k) pro vypocet CRC-10.
    std::array<uint8_t, 24> raw{};
    std::memcpy(raw.data(), handle.data(), kInviteHandleSize);
    std::memcpy(raw.data() + kInviteHandleSize, secret_k.data(), kInviteSecretSize);
    const uint16_t crc = computeCrc10(raw);

    // 202 bitu (h || k || crc10) + 3 nulove prebytecne bity = 205 bitu = 41 znaku Base32 (26 B buffer).
    std::array<uint8_t, 26> bits{};
    std::memcpy(bits.data(), raw.data(), 24);
    bits[24] = static_cast<uint8_t>((crc >> 2) & 0xFFu);
    bits[25] = static_cast<uint8_t>((crc & 0x03u) << 6);   // bity 202..204 (spodni 6 bitu) jsou 0

    std::string out;
    out.reserve(kInviteCodeChars);
    for (size_t i = 0; i < kInviteCodeChars; ++i) {
        const size_t bit_pos  = i * 5;
        const size_t byte_idx = bit_pos / 8;
        const size_t bit_off  = bit_pos % 8;

        uint16_t word = static_cast<uint16_t>(bits[byte_idx]) << 8;
        if (byte_idx + 1 < bits.size()) {
            word |= static_cast<uint16_t>(bits[byte_idx + 1]);
        }
        const uint8_t sym = static_cast<uint8_t>((word >> (11 - bit_off)) & 0x1Fu);
        out.push_back(kCrockfordAlphabet[sym]);
    }

    crypto::secureZero(raw.data(), raw.size());
    crypto::secureZero(bits.data(), bits.size());
    return out;
}

Result<std::string> formatInviteCode(const InviteHandle& handle, ByteView secret_k) {
    auto compact_res = formatCompactInviteCode(handle, secret_k);
    if (!compact_res.ok()) return compact_res.error();
    auto& compact = compact_res.value();

    std::string out;
    out.reserve(kInviteCodeChars + (kInviteCodeChars / 4));
    for (size_t i = 0; i < compact.size(); ++i) {
        if (i > 0 && (i % 4) == 0) out.push_back('-');
        out.push_back(compact[i]);
    }
    crypto::secureZero(compact.data(), compact.size());
    return out;
}

Result<std::string> formatInviteUri(const InviteHandle& handle, ByteView secret_k) {
    auto compact_res = formatCompactInviteCode(handle, secret_k);
    if (!compact_res.ok()) return compact_res.error();
    std::string uri;
    uri.reserve(kInviteUriPrefixV2.size() + compact_res.value().size());
    uri.append(kInviteUriPrefixV2);
    uri.append(compact_res.value());
    crypto::secureZero(compact_res.value().data(), compact_res.value().size());
    return uri;
}

Result<std::string> normalizeInviteUri(std::string_view uri_or_code) {
    auto parsed = parseInviteCode(uri_or_code);
    if (!parsed.ok()) return parsed.error();
    return formatInviteUri(parsed.value().handle, parsed.value().secret_k.view());
}

Result<InviteCode> parseInviteCode(std::string_view encoded) {
    auto isSpace = [](char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!encoded.empty() && isSpace(encoded.front())) encoded.remove_prefix(1);
    while (!encoded.empty() && isSpace(encoded.back())) encoded.remove_suffix(1);
    if (encoded.empty()) {
        return makeError(ErrorCode::Format, "invite: empty invite token or URI");
    }

    bool is_uri = false;
    if (encoded.find("://") != std::string_view::npos || encoded.find(':') != std::string_view::npos) {
        if (encoded.size() <= kInviteUriPrefixV2.size()) {
            return makeError(ErrorCode::Format, "invite: invalid canonical invite URI");
        }
        auto toLowerAscii = [](char c) noexcept -> char {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        };
        for (size_t i = 0; i < kInviteUriPrefixV2.size(); ++i) {
            if (toLowerAscii(encoded[i]) != kInviteUriPrefixV2[i]) {
                return makeError(ErrorCode::Format,
                                 "invite: unsupported URI prefix (expected apchat://invite/v2/<token>)");
            }
        }
        encoded.remove_prefix(kInviteUriPrefixV2.size());
        is_uri = true;
    }

    std::array<uint8_t, kInviteCodeChars> symbols{};
    size_t count = 0;

    for (const char ch : encoded) {
        if (ch == '-') continue;
        if (!is_uri && isSpace(ch)) continue;
        const int v = decodeCrockfordChar(ch);
        if (v < 0) {
            crypto::secureZero(symbols.data(), symbols.size());
            return makeError(ErrorCode::Format, "invite: invalid Crockford Base32 character");
        }
        if (count >= kInviteCodeChars) {
            crypto::secureZero(symbols.data(), symbols.size());
            return makeError(ErrorCode::Format, "invite: code too long");
        }
        symbols[count++] = static_cast<uint8_t>(v);
    }

    if (count != kInviteCodeChars) {
        crypto::secureZero(symbols.data(), symbols.size());
        return makeError(ErrorCode::Format, "invite: code must have exactly 41 characters");
    }

    // Poskladame 205 bitu do 26 bajtu (MSB-first).
    std::array<uint8_t, 26> bits{};
    for (size_t i = 0; i < kInviteCodeChars; ++i) {
        const size_t   bit_pos  = i * 5;
        const size_t   byte_idx = bit_pos / 8;
        const size_t   bit_off  = bit_pos % 8;
        const uint16_t shifted  = static_cast<uint16_t>(symbols[i]) << (11 - bit_off);
        bits[byte_idx] |= static_cast<uint8_t>((shifted >> 8) & 0xFFu);
        if (byte_idx + 1 < bits.size()) {
            bits[byte_idx + 1] |= static_cast<uint8_t>(shifted & 0xFFu);
        }
    }
    crypto::secureZero(symbols.data(), symbols.size());

    // Posledni 3 bity z 205 (bity 202..204, tj. bity 5..3 v bits[25]) MUSI byt 0.
    if ((bits[25] & 0x3Fu) != 0) {
        crypto::secureZero(bits.data(), bits.size());
        return makeError(ErrorCode::Format, "invite: non-zero padding bits");
    }

    const uint16_t parsed_crc   = static_cast<uint16_t>((static_cast<uint16_t>(bits[24]) << 2) | (bits[25] >> 6));
    const uint16_t expected_crc = computeCrc10(ByteView(bits.data(), 24));
    if (parsed_crc != expected_crc) {
        crypto::secureZero(bits.data(), bits.size());
        return makeError(ErrorCode::Format, "invite: checksum mismatch");
    }

    InviteCode out;
    std::memcpy(out.handle.data(), bits.data(), kInviteHandleSize);
    out.secret_k = crypto::SecretBytes(ByteView(bits.data() + kInviteHandleSize, kInviteSecretSize));
    crypto::secureZero(bits.data(), bits.size());
    return out;
}

Result<crypto::SecretBytes> deriveInviteKeyA(const InviteHandle& handle, ByteView secret_k) {
    if (secret_k.size() != kInviteSecretSize) {
        return makeError(ErrorCode::InvalidArgument, "invite: secret_k must be 16 bytes");
    }
    constexpr std::string_view kPrefix = "apchat-invite-a/1";
    std::vector<uint8_t> info;
    info.reserve(kPrefix.size() + handle.size());
    info.insert(info.end(), kPrefix.begin(), kPrefix.end());
    info.insert(info.end(), handle.begin(), handle.end());
    return crypto::hkdfSha256(kZeroSalt, secret_k, info, crypto::kAeadKeySize);
}

Result<crypto::SecretBytes> deriveInviteKeyB(const InviteHandle& handle, ByteView secret_k, ByteView box_a) {
    if (secret_k.size() != kInviteSecretSize) {
        return makeError(ErrorCode::InvalidArgument, "invite: secret_k must be 16 bytes");
    }
    if (box_a.empty()) {
        return makeError(ErrorCode::InvalidArgument, "invite: box_a must not be empty");
    }
    auto box_a_hash = crypto::sha256(box_a);
    if (!box_a_hash.ok()) return box_a_hash.error();

    constexpr std::string_view kPrefix = "apchat-invite-b/1";
    std::vector<uint8_t> info;
    info.reserve(kPrefix.size() + handle.size() + box_a_hash.value().size());
    info.insert(info.end(), kPrefix.begin(), kPrefix.end());
    info.insert(info.end(), handle.begin(), handle.end());
    info.insert(info.end(), box_a_hash.value().begin(), box_a_hash.value().end());
    return crypto::hkdfSha256(kZeroSalt, secret_k, info, crypto::kAeadKeySize);
}

Result<std::vector<uint8_t>> encodeInviteBundle(const InviteBundle& bundle) {
    if (const Status st = validateBundle(bundle); !st.ok()) return st;

    codec::CborValue m = codec::CborValue::map();
    m.set("version", codec::CborValue::unsignedInteger(bundle.version));
    m.set("user_public_key", codec::CborValue::bytes(bundle.user_public_key));
    m.set("signed_device_list", codec::CborValue::bytes(bundle.signed_device_list));
    m.set("name", codec::CborValue::text(bundle.name));
    return codec::encodeCbor(m);
}

Result<InviteBundle> decodeInviteBundle(ByteView cbor_bytes) {
    auto val = codec::decodeCbor(cbor_bytes);
    if (!val.ok()) return val.error();

    const codec::CborValue& m = val.value();
    if (!m.isMap()) {
        return makeError(ErrorCode::Format, "invite: bundle is not a CBOR map");
    }
    const bool has_full_ver = m.hasExactKeys({"version", "user_public_key", "signed_device_list", "name"});
    const bool has_legacy_v = !has_full_ver && m.hasExactKeys({"v", "user_public_key", "signed_device_list", "name"});
    if (!has_full_ver && !has_legacy_v) {
        return makeError(ErrorCode::Format, "invite: invalid bundle keys");
    }

    const auto* v_v    = m.find(has_full_ver ? "version" : "v");
    const auto* pk_v   = m.find("user_public_key");
    const auto* sdl_v  = m.find("signed_device_list");
    const auto* name_v = m.find("name");
    if (!v_v->isUnsigned() || !pk_v->isBytesOfSize(crypto::kP256PublicKeySize) ||
        !sdl_v->isBytes() || !name_v->isText()) {
        return makeError(ErrorCode::Format, "invite: invalid bundle field types");
    }

    InviteBundle out;
    out.version = v_v->asUnsigned();
    std::memcpy(out.user_public_key.data(), pk_v->asBytes().data(), crypto::kP256PublicKeySize);
    out.signed_device_list.assign(sdl_v->asBytes().begin(), sdl_v->asBytes().end());
    out.name = std::string(name_v->asText());

    if (const Status st = validateBundle(out); !st.ok()) return st;
    return out;
}

Result<std::vector<uint8_t>> sealInviteBoxA(const InviteHandle& handle, ByteView secret_k,
                                            const InviteBundle& bundle) {
    auto ka = deriveInviteKeyA(handle, secret_k);
    if (!ka.ok()) return ka.error();
    return sealBoxWithKey(ka.value().view(), bundle);
}

Result<InviteBundle> openInviteBoxA(const InviteHandle& handle, ByteView secret_k, ByteView box_a) {
    auto ka = deriveInviteKeyA(handle, secret_k);
    if (!ka.ok()) return ka.error();
    return openBoxWithKey(ka.value().view(), box_a);
}

Result<std::vector<uint8_t>> sealInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                            ByteView box_a, const InviteBundle& bundle) {
    auto kb = deriveInviteKeyB(handle, secret_k, box_a);
    if (!kb.ok()) return kb.error();
    return sealBoxWithKey(kb.value().view(), bundle);
}

Result<InviteBundle> openInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                    ByteView box_a, ByteView box_b) {
    auto kb = deriveInviteKeyB(handle, secret_k, box_a);
    if (!kb.ok()) return kb.error();
    return openBoxWithKey(kb.value().view(), box_b);
}

Result<ithaca::ap::identity::DeviceList> verifyInviteBundle(const InviteBundle& bundle) {
    if (const Status st = validateBundle(bundle); !st.ok()) return st;
    if (bundle.signed_device_list.size() > kMaxInviteDeviceListBytes) {
        return makeError(ErrorCode::Format, "invite: signed_device_list exceeds 12 KiB limit");
    }

    auto decoded = ithaca::ap::identity::decodeSignedDeviceList(bundle.signed_device_list);
    if (!decoded.ok()) {
        return makeError(ErrorCode::Format, "invite: invalid SignedDeviceList envelope");
    }

    // Overeni ECDSA P-256 podpisu "ap-list/1" || list_bytes proti bundle.user_public_key.
    constexpr std::string_view kListDomain = "ap-list/1";
    std::vector<uint8_t> signed_msg;
    signed_msg.reserve(kListDomain.size() + decoded.value().list_bytes.size());
    signed_msg.insert(signed_msg.end(), kListDomain.begin(), kListDomain.end());
    signed_msg.insert(signed_msg.end(), decoded.value().list_bytes.begin(), decoded.value().list_bytes.end());

    if (const Status verified = crypto::p256Verify(bundle.user_public_key, signed_msg, decoded.value().signature);
        !verified.ok()) {
        return makeError(ErrorCode::VerificationFailed, "invite: SignedDeviceList signature verification failed");
    }

    auto parsed = ithaca::ap::identity::parseDeviceList(decoded.value().list_bytes);
    if (!parsed.ok()) {
        return makeError(ErrorCode::Format, "invite: invalid DeviceList payload");
    }
    return parsed.take();
}

Result<VerifiedInviteBox> openAndVerifyInviteBoxA(const InviteHandle& handle, ByteView secret_k, ByteView box_a) {
    auto bundle_res = openInviteBoxA(handle, secret_k, box_a);
    if (!bundle_res.ok()) return bundle_res.error();
    auto list_res = verifyInviteBundle(bundle_res.value());
    if (!list_res.ok()) return list_res.error();
    auto fp_res = ithaca::ap::secure::userKeyFingerprint(bundle_res.value().user_public_key);
    if (!fp_res.ok()) return fp_res.error();

    VerifiedInviteBox out;
    out.bundle      = bundle_res.take();
    out.device_list = list_res.take();
    out.user_fp     = fp_res.value();
    return out;
}

Result<VerifiedInviteBox> openAndVerifyInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                                  ByteView box_a, ByteView box_b) {
    auto bundle_res = openInviteBoxB(handle, secret_k, box_a, box_b);
    if (!bundle_res.ok()) return bundle_res.error();
    auto list_res = verifyInviteBundle(bundle_res.value());
    if (!list_res.ok()) return list_res.error();
    auto fp_res = ithaca::ap::secure::userKeyFingerprint(bundle_res.value().user_public_key);
    if (!fp_res.ok()) return fp_res.error();

    VerifiedInviteBox out;
    out.bundle      = bundle_res.take();
    out.device_list = list_res.take();
    out.user_fp     = fp_res.value();
    return out;
}

SafetyCode safetyCode(const UserFp& fp_a, const UserFp& fp_b) noexcept {
    const UserFp& lo = (fp_a <= fp_b) ? fp_a : fp_b;
    const UserFp& hi = (fp_a <= fp_b) ? fp_b : fp_a;

    SafetyCode out{};
    std::memcpy(out.data(), lo.data(), 16);
    std::memcpy(out.data() + 16, hi.data(), 16);
    return out;
}

std::string formatSafetyCode(const SafetyCode& code) {
    std::string out;
    out.reserve(64 + 15);
    for (size_t i = 0; i < code.size(); ++i) {
        if (i > 0 && (i % 2) == 0) out.push_back(' ');
        out.push_back(kHexUpper[(code[i] >> 4) & 0x0Fu]);
        out.push_back(kHexUpper[code[i] & 0x0Fu]);
    }
    return out;
}

std::string formatSafetyCode(const UserFp& fp_a, const UserFp& fp_b) {
    return formatSafetyCode(safetyCode(fp_a, fp_b));
}

}  // namespace apchat::v2
