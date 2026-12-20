// @component apchat_protocol_v2
// @purpose   Ramce protokolu apchat v2: typy, meze, deterministicky CBOR kodek, podpisy obalky, ID konverzaci a QoS priority.
// @depends   core, crypto, ap_secure
// @thread    any
//
// Specifikace: apchat/docs/protocol-v2.md a protocol-v2.cddl.
// Ramec na drate: 2 B big-endian delka (1..65519 = 1 Noise ramec) + deterministicke CBOR.
// 100 % sans-I/O, zadne vyjimky, prisny std::span.
#pragma once

#include <ithaca/ap/secure/types.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/device_keys.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace apchat::v2 {

using namespace ::ithaca;
using namespace ::ithaca::ap;

using ByteView       = std::span<const uint8_t>;
using ConversationId = std::array<uint8_t, 16>;
using StreamId       = std::array<uint8_t, 8>;
using DeviceId       = secure::DeviceId;       // 32 B
using UserFp         = std::array<uint8_t, 32>;
using BlobId         = std::array<uint8_t, 32>;
using CallId         = std::array<uint8_t, 16>;

inline constexpr uint16_t kProtocolVersionV2        = 2;
inline constexpr size_t   kMaxFrameBytesV2          = 65519;             // 1 Noise ramec (65535 - 16 B tag)
inline constexpr size_t   kMaxReaderBufferBytes     = 4 * kMaxFrameBytesV2;
inline constexpr size_t   kMaxBlobChunkBytes        = 49152;             // 48 KiB
inline constexpr uint64_t kDirectBlobThresholdBytes = 8ull * 1024 * 1024;
inline constexpr uint64_t kMaxBlobSizeBytes         = 100ull * 1024 * 1024;
inline constexpr size_t   kMaxVersionsV2            = 8;
inline constexpr size_t   kMaxCapabilitiesV2        = 32;
inline constexpr size_t   kMaxCapabilityNameBytes   = 32;
inline constexpr size_t   kMaxHaveEntriesV2         = 64;
inline constexpr size_t   kMaxNoteBytesV2           = 128;
inline constexpr size_t   kMaxKindBytesV2           = 32;
inline constexpr size_t   kMaxCallCodecs            = 8;
inline constexpr size_t   kMaxCallCodecBytes        = 16;
inline constexpr size_t   kMaxCallCandidates        = 16;
inline constexpr size_t   kMaxCandidateAddrBytes    = 64;
inline constexpr uint64_t kMaxSeqV2                 = 9007199254740991ull;   // 2^53 - 1
inline constexpr uint64_t kMaxTimeMsV2              = 253402300799999ull;
inline constexpr uint64_t kMaxTimeSecondsV2         = 253402300799ull;

enum class ConversationKindV2 : uint8_t { Self, Contact, Group };
enum class PresenceStateV2    : uint8_t { Available, Away, Busy, Sleep, Unavailable };
enum class ByeReasonV2        : uint8_t { Idle, Shutdown, Disabled, Duplicate, Invalid, VersionIncompatible, Limit, Timeout, Storage };
enum class BlobCancelReasonV2 : uint8_t { User, NotFound, Limit, Corrupt, Timeout };
enum class CallRejectReasonV2 : uint8_t { Busy, Declined, Unsupported, Timeout };
enum class CallHangupReasonV2 : uint8_t { Normal, Error, Network, Timeout };
enum class CandidateKindV2    : uint8_t { Host, Srflx, Relay };

// 5stupnova QoS priorita pro razeni vystupni fronty v takeOutput().
enum class QosPriority : uint8_t {
    P0 = 0,   // bye, hello, call_*
    P1 = 1,   // ack, sync, message
    P2 = 2,   // presence (vcetne sleep), typing, read
    P3 = 3,   // blob_* pro direct (<= 8 MiB)
    P4 = 4,   // blob_* pro big (> 8 MiB, token-bucket)
};

// Jmena vyctu na drate. Vlakno: libovolne, RT-SAFE.
const char* conversationKindV2Name(ConversationKindV2 kind) noexcept;
const char* presenceStateV2Name(PresenceStateV2 state) noexcept;
const char* byeReasonV2Name(ByeReasonV2 reason) noexcept;
const char* blobCancelReasonV2Name(BlobCancelReasonV2 reason) noexcept;
const char* callRejectReasonV2Name(CallRejectReasonV2 reason) noexcept;
const char* callHangupReasonV2Name(CallHangupReasonV2 reason) noexcept;
const char* candidateKindV2Name(CandidateKindV2 kind) noexcept;

std::optional<ConversationKindV2> parseConversationKindV2(std::string_view name) noexcept;
std::optional<PresenceStateV2>    parsePresenceStateV2(std::string_view name) noexcept;
std::optional<ByeReasonV2>        parseByeReasonV2(std::string_view name) noexcept;
std::optional<BlobCancelReasonV2> parseBlobCancelReasonV2(std::string_view name) noexcept;
std::optional<CallRejectReasonV2> parseCallRejectReasonV2(std::string_view name) noexcept;
std::optional<CallHangupReasonV2> parseCallHangupReasonV2(std::string_view name) noexcept;
std::optional<CandidateKindV2>    parseCandidateKindV2(std::string_view name) noexcept;

struct StreamSeqV2 {
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t seq = 0;
    bool operator==(const StreamSeqV2&) const = default;
};

struct HelloFrameV2 {
    std::vector<uint16_t>    protocol_versions{kProtocolVersionV2};   // ostre vzestupne, 1..8
    DeviceId                 device_id{};
    std::vector<std::string> capabilities;                            // ostre vzestupne, unikatni, 0..32
    bool operator==(const HelloFrameV2&) const = default;
};

struct SyncFrameV2 {
    ConversationId           conversation_id{};
    ConversationKindV2       kind = ConversationKindV2::Self;
    std::vector<StreamSeqV2> have;   // ostre vzestupne dle (origin_device_id, stream)
    bool                     more = false;
    bool operator==(const SyncFrameV2&) const = default;
};

// Jednotna podepsana obalka zpravy.
// `payload_cbor` jsou surove kanonicke CBOR bajty mapy `payload` (bez re-serializace).
struct MessageFrameV2 {
    ConversationId        conversation_id{};
    DeviceId              origin_device_id{};
    StreamId              stream{};
    uint64_t              seq = 0;
    uint64_t              sent_at_ms = 0;
    std::string           kind;            // napr. "text.1", "scratchpad.1", "group_roster.1"
    uint64_t              roster_ver = 0;  // 0 pro self/contact, >= 1 pro group
    std::vector<uint8_t>  payload_cbor;    // surovy deterministicky CBOR vyrez mapy payload
    crypto::P256Signature sig{};           // 64 B ECDSA-P256 nad envelopeDigest
    bool operator==(const MessageFrameV2&) const = default;
};

struct AckFrameV2 {
    ConversationId conversation_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       received = 0;
    uint64_t       have = 0;
    bool operator==(const AckFrameV2&) const = default;
};

struct ByeFrameV2 {
    ByeReasonV2 reason = ByeReasonV2::Shutdown;
    bool operator==(const ByeFrameV2&) const = default;
};

struct BlobRequestFrameV2 {
    ConversationId conversation_id{};
    BlobId         blob_id{};
    uint64_t       offset = 0;
    uint32_t       max_bytes = 0;   // 1..49152
    bool operator==(const BlobRequestFrameV2&) const = default;
};

struct BlobChunkFrameV2 {
    BlobId               blob_id{};
    uint64_t             offset = 0;
    std::vector<uint8_t> data;   // 0..49152
    bool                 eof = false;
    bool operator==(const BlobChunkFrameV2&) const = default;
};

struct BlobCancelFrameV2 {
    BlobId             blob_id{};
    BlobCancelReasonV2 reason = BlobCancelReasonV2::User;
    bool operator==(const BlobCancelFrameV2&) const = default;
};

struct PresenceFrameV2 {
    PresenceStateV2 state = PresenceStateV2::Available;
    std::string     note;
    uint64_t        changed_at = 0;
    bool operator==(const PresenceFrameV2&) const = default;
};

struct TypingFrameV2 {
    ConversationId conversation_id{};
    bool           active = false;
    bool operator==(const TypingFrameV2&) const = default;
};

struct ReadFrameV2 {
    ConversationId conversation_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       seq = 0;
    uint64_t       read_at_ms = 0;
    bool operator==(const ReadFrameV2&) const = default;
};

struct CallCandidateV2 {
    std::string     addr;
    uint16_t        port = 0;
    CandidateKindV2 kind = CandidateKindV2::Host;
    bool operator==(const CallCandidateV2&) const = default;
};

struct CallInviteFrameV2 {
    CallId                   call_id{};
    ConversationId           conversation_id{};
    bool                     video = false;
    std::vector<std::string> codecs;
    bool operator==(const CallInviteFrameV2&) const = default;
};

struct CallAnswerFrameV2 {
    CallId      call_id{};
    bool        video = false;
    std::string codec;
    bool operator==(const CallAnswerFrameV2&) const = default;
};

struct CallRejectFrameV2 {
    CallId             call_id{};
    CallRejectReasonV2 reason = CallRejectReasonV2::Declined;
    bool operator==(const CallRejectFrameV2&) const = default;
};

struct CallHangupFrameV2 {
    CallId             call_id{};
    CallHangupReasonV2 reason = CallHangupReasonV2::Normal;
    bool operator==(const CallHangupFrameV2&) const = default;
};

struct CallCandidatesFrameV2 {
    CallId                       call_id{};
    std::vector<CallCandidateV2> candidates;
    bool operator==(const CallCandidatesFrameV2&) const = default;
};

struct CallStatsFrameV2 {
    CallId   call_id{};
    uint32_t rtt_ms = 0;
    uint16_t loss_permille = 0;
    uint32_t bitrate_kbps = 0;
    bool     video_active = false;
    bool operator==(const CallStatsFrameV2&) const = default;
};

using FrameV2 = std::variant<
    HelloFrameV2,
    SyncFrameV2,
    MessageFrameV2,
    AckFrameV2,
    ByeFrameV2,
    BlobRequestFrameV2,
    BlobChunkFrameV2,
    BlobCancelFrameV2,
    PresenceFrameV2,
    TypingFrameV2,
    ReadFrameV2,
    CallInviteFrameV2,
    CallAnswerFrameV2,
    CallRejectFrameV2,
    CallHangupFrameV2,
    CallCandidatesFrameV2,
    CallStatsFrameV2>;

// Nazev typu ramce na drate ("hello", "message", ...). RT-SAFE.
const char* frameTypeNameV2(const FrameV2& frame) noexcept;

// QoS priorita ramce (P0..P4). U blob_* rozhoduje `blob_is_big` (false = P3 direct, true = P4 big).
QosPriority framePriority(const FrameV2& frame, bool blob_is_big = false) noexcept;

// Deterministicke CBOR kodovani/dekodovani (bez 2 B delky). Kontroluje limit kMaxFrameBytesV2.
Result<std::vector<uint8_t>> encodeFrameV2(const FrameV2& frame);
Result<FrameV2>              decodeFrameV2(ByteView body);

// 2 B big-endian delka + telo. Chyba InvalidArgument pokud delka mimo 1..kMaxFrameBytesV2.
Result<std::vector<uint8_t>> withLengthV2(ByteView body);

// Sklada ramce v2 z proudu bajtu s limitem kMaxFrameBytesV2 (65519 B). Vlakno: jedno.
class FrameReaderV2 {
public:
    Status                              feed(ByteView data);
    std::optional<std::vector<uint8_t>> next();
    size_t                              pending() const noexcept { return buffer_.size() - offset_; }

private:
    std::vector<uint8_t> buffer_;
    size_t               offset_ = 0;
    size_t               scanned_ = 0;
    bool                 failed_ = false;
};

// ID konverzaci v2 nad 32 B otisky uctu (user_fp).
Result<ConversationId> selfConversationIdV2(ByteView user_fp);
Result<ConversationId> contactConversationIdV2(ByteView fp_a, ByteView fp_b);

// Domenovy digest obalky nad surovym kanonickym CBOR vyrezem `payload_cbor`.
Result<crypto::Sha256Digest> envelopeDigest(const MessageFrameV2& msg);
Status                       signEnvelope(MessageFrameV2& msg, crypto::DeviceKeys& keys);
Status                       verifyEnvelopeSignature(const MessageFrameV2& msg, ByteView signing_public_key);

// Kontrola povolenych znaku UTF-8 textu (note = false povoluje \t a \n).
bool isAllowedTextV2(std::string_view utf8, bool note) noexcept;

// Prirustkovy FIPS 180-4 SHA-256 pro streamovane soubory/bloby/zalohy bez nacitani do RAM.
// Destruktor bezpecne nuluje vnitrni stav a buffer pres crypto::secureZero.
class Sha256Stream {
public:
    Sha256Stream() noexcept;
    ~Sha256Stream() noexcept;

    Sha256Stream(const Sha256Stream&) = delete;
    Sha256Stream& operator=(const Sha256Stream&) = delete;

    void                 reset() noexcept;
    void                 update(ByteView data) noexcept;
    crypto::Sha256Digest finish() noexcept;

private:
    void compressBlock(const uint8_t* block) noexcept;

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> buffer_{};
    size_t                  buffer_len_ = 0;
    uint64_t                total_bytes_ = 0;
};

}  // namespace apchat::v2
