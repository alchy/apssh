// @component apchat_modules
// @purpose   QR pozvanky (Crockford Base32 + CRC-10, jednosmerne AEAD boxy box_a/box_b) a kod bezpecnosti dvojice.
// @depends   core, crypto, ap_identity, apchat_protocol_v2
// @thread    any
#pragma once

#include <apchat/v2/frames.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/secret_bytes.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using InviteHandle = std::array<uint8_t, 8>;
using SafetyCode   = std::array<uint8_t, 32>;

inline constexpr size_t           kInviteHandleSize         = 8;
inline constexpr size_t           kInviteSecretSize         = 16;
inline constexpr size_t           kInviteCodeChars          = 41;   // 205 bitu = 64 b (h) + 128 b (k) + 10 b (CRC-10) + 3 nulove bity
inline constexpr size_t           kMaxInviteNameBytes       = 64;
inline constexpr size_t           kMaxInviteDeviceListBytes = 12288;   // strop 12 KiB pro SignedDeviceList, aby CBOR + AEAD box neprekrocil 16 KiB
inline constexpr size_t           kMaxControlInviteBoxBytes = 16384;   // strop 16 KiB pro box_a / box_b na ridici lince
inline constexpr std::string_view kInviteUriPrefixV2        = "apchat://invite/v2/";

// Rozparsovana nebo vygenerovana pozvanka (h || k). Tajemstvi k zije jen v SecretBytes.
struct InviteCode {
    InviteHandle        handle{};
    crypto::SecretBytes secret_k;   // 16 B
};

// Obsah sifrovaneho boxu pozvanky (kanonicke CBOR bez user_id/realm - ty jsou v podepsanem seznamu).
struct InviteBundle {
    uint64_t              version = 1;
    crypto::P256PublicKey user_public_key{};
    std::vector<uint8_t>  signed_device_list;
    std::string           name;   // 0..64 B UTF-8, jen navrh jmena
    bool operator==(const InviteBundle&) const = default;
};

// Generuje nahodnou pozvanku (64 b handle + 128 b tajemstvi k z CSPRNG).
Result<InviteCode> generateInviteCode();

// Zakoduje (h, k) do 41 znaku Crockford Base32 (bez I/L/O/U) s 10b CRC-10, formatovano po 4 znacich.
Result<std::string> formatInviteCode(const InviteHandle& handle, ByteView secret_k);

// Zakoduje (h, k) do kompaktniho 41znakoveho Crockford Base32 tokenu bez pomlcek.
Result<std::string> formatCompactInviteCode(const InviteHandle& handle, ByteView secret_k);

// Zakoduje (h, k) do kanonickeho URI `apchat://invite/v2/<41-char-crockford-base32>`.
Result<std::string> formatInviteUri(const InviteHandle& handle, ByteView secret_k);

// Zvaliduje libovolny vstup (kanonicke URI `apchat://invite/v2/<token>` nebo holych 41 znaku Crockford Base32)
// a vrati kanonicke URI `apchat://invite/v2/<41-char-crockford-base32>`.
Result<std::string> normalizeInviteUri(std::string_view uri_or_code);

// Jediny kanonicky parser pozvanek: prijima `apchat://invite/v2/<41-char-crockford-base32>` i holych
// 41 znaku Crockford Base32 (case-insensitive, ignoruje volitelne pomlcky a mezery).
// Odmita jine URI schema/verzi, I/L/O/U, nenulove 3 prebytecne bity nebo nesouhlasici 10b CRC-10 (ErrorCode::Format).
Result<InviteCode> parseInviteCode(std::string_view encoded);

// Jednosmerne klice pozvanky:
//   K_a = HKDF-SHA256(salt = 32x0, ikm = k, info = "apchat-invite-a/1" || h)
//   K_b = HKDF-SHA256(salt = 32x0, ikm = k, info = "apchat-invite-b/1" || h || SHA-256(box_a))
Result<crypto::SecretBytes> deriveInviteKeyA(const InviteHandle& handle, ByteView secret_k);
Result<crypto::SecretBytes> deriveInviteKeyB(const InviteHandle& handle, ByteView secret_k, ByteView box_a);

// Prisne deterministicke CBOR kodovani/dekodovani bundle pozvanky.
Result<std::vector<uint8_t>> encodeInviteBundle(const InviteBundle& bundle);
Result<InviteBundle>         decodeInviteBundle(ByteView cbor_bytes);

// Sifrovani a desifrovani jednosmernych AEAD boxu (nonce 12 B CSPRNG || AES-256-GCM, aad = "").
Result<std::vector<uint8_t>> sealInviteBoxA(const InviteHandle& handle, ByteView secret_k,
                                            const InviteBundle& bundle);
Result<InviteBundle>         openInviteBoxA(const InviteHandle& handle, ByteView secret_k,
                                            ByteView box_a);
Result<std::vector<uint8_t>> sealInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                            ByteView box_a, const InviteBundle& bundle);
Result<InviteBundle>         openInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                            ByteView box_a, ByteView box_b);

// Striktni overeni SignedDeviceList v InviteBundle: strop 16 KiB, dekodovani CBOR obalu,
// ECDSA P-256 podpis ("ap-list/1" || list_bytes) proti bundle.user_public_key a parseDeviceList.
Result<ithaca::ap::identity::DeviceList> verifyInviteBundle(const InviteBundle& bundle);

struct VerifiedInviteBox {
    InviteBundle                   bundle;
    ithaca::ap::identity::DeviceList device_list;
    UserFp                         user_fp{};
};

// Desifruje box_a / box_b a zaroven striktne overi SignedDeviceList + odvozeni user_fp.
Result<VerifiedInviteBox> openAndVerifyInviteBoxA(const InviteHandle& handle, ByteView secret_k,
                                                  ByteView box_a);
Result<VerifiedInviteBox> openAndVerifyInviteBoxB(const InviteHandle& handle, ByteView secret_k,
                                                  ByteView box_a, ByteView box_b);

// Kod bezpecnosti dvojice: min(fpA, fpB)[0..16] || max(fpA, fpB)[0..16] (256 bitu).
SafetyCode  safetyCode(const UserFp& fp_a, const UserFp& fp_b) noexcept;
// Formatuje 256b kod bezpecnosti jako 64 velkych hex znaku ve skupinach po 4.
std::string formatSafetyCode(const SafetyCode& code);
std::string formatSafetyCode(const UserFp& fp_a, const UserFp& fp_b);

}  // namespace apchat::v2
