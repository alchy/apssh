// @component apchat
// @purpose   Ramce relace aplikace `chat` (verze 1): typy, meze, prisny kodek deterministickeho CBOR, ramovani delkou, id konverzaci a kontrola textu.
// @depends   core, ap_secure
// @thread    any
//
// Format: docs/protocols/apssh-chat.md. Ramec na drate = 2 B delka (big-endian, 1..16384) + telo
// (deterministicke CBOR, mapa s presne danymi klici). Vse bez I/O; vlakno libovolne mimo RT (alokace).
#pragma once

#include <ithaca/ap/secure/types.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/core/result.h>

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace apchat {

// apchat stoji na knihovne ithaca-lib (protokol ap): jeji jmena pouziva bez predpony.
using namespace ::ithaca;
using namespace ::ithaca::ap;

using ByteView       = std::span<const uint8_t>;
using ConversationId = std::array<uint8_t, 16>;
using StreamId       = std::array<uint8_t, 8>;
using DeviceId       = secure::DeviceId;   // std::array<uint8_t, 32>

inline constexpr const char* kApplication     = "chat";   // pole `application` zpravy `connect`
inline constexpr const char* kRealm           = "apchat"; // realm, ve kterem se zarizeni apchat registruje (vlastni ucty)
inline constexpr uint16_t    kProtocolVersion = 1;
inline constexpr size_t      kMaxFrameBytes   = 16384;    // telo ramce bez 2 B delky
inline constexpr size_t      kMaxTextBytes    = 8192;
inline constexpr size_t      kMaxNoteBytes    = 128;
inline constexpr size_t      kMaxHaveEntries  = 64;       // v jednom ramci sync
inline constexpr size_t      kMaxVersions     = 8;
inline constexpr uint64_t    kMaxSeq          = 9007199254740991ull;   // 2^53 - 1
inline constexpr uint64_t    kMaxTimeMs       = 253402300799999ull;    // 9999-12-31
inline constexpr uint64_t    kMaxTimeSeconds  = 253402300799ull;

// Konverzace patri UCTUM (lidem), ne zarizenim: self = Poznamky mezi vlastnimi zarizenimi, contact = dva ucty
// (zpravy jdou vsem zarizenim prijemce i ostatnim zarizenim odesilatele).
enum class ConversationKind : uint8_t { Self, Contact };
enum class PresenceState    : uint8_t { Available, Away, Busy };
enum class ByeReason        : uint8_t { Idle, Shutdown, Disabled, Duplicate, Invalid, VersionIncompatible, Limit, Timeout, Storage };
// Proc relace skoncila chybou protejsku (log `chat_frame_refused`, text chyby decodeFrame).
enum class Refusal : uint8_t {
    FrameLength, Decode, UnknownType, Field, Text, HaveOrder, NotMember, ConversationKind,
    Origin, HelloMissing, HelloRepeated, HelloIdentity, Version, SyncRepeated, TimeOrder, Rate,
};

// Jmena na drate / v logu ("self", "available", "idle", "frame_length", ...). Vlakno: libovolne, RT-SAFE.
const char* conversationKindName(ConversationKind kind) noexcept;
const char* presenceStateName(PresenceState state) noexcept;
const char* byeReasonName(ByeReason reason) noexcept;
const char* refusalName(Refusal refusal) noexcept;
std::optional<ConversationKind> parseConversationKind(std::string_view name) noexcept;
std::optional<PresenceState>    parsePresenceState(std::string_view name) noexcept;
std::optional<ByeReason>        parseByeReason(std::string_view name) noexcept;

// Polozka `have`: proud (autor, nahodnych 8 B) a souvisla rada 1..seq. Usporadani (origin_device_id, stream) bajtove.
struct StreamSeq {
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t seq = 0;
    bool operator==(const StreamSeq&) const = default;
};

struct HelloFrame {
    std::vector<uint16_t> protocol_versions{kProtocolVersion};   // ostre vzestupne, 1..8 polozek
    DeviceId              device_id{};                           // odesilatel
    bool operator==(const HelloFrame&) const = default;
};
struct SyncFrame {
    ConversationId         conversation_id{};
    ConversationKind       kind = ConversationKind::Self;
    std::vector<StreamSeq> have;   // ostre vzestupne podle (origin_device_id, stream), seq >= 1
    bool                   more = false;
    bool operator==(const SyncFrame&) const = default;
};
struct MessageFrame {
    ConversationId conversation_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       seq = 0;
    uint64_t       sent_at_ms = 0;
    std::string    text;
    bool operator==(const MessageFrame&) const = default;
};
struct AckFrame {
    ConversationId conversation_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       received = 0;   // nejvyssi seq prijaty z proudu v davce (>= 1)
    uint64_t       have = 0;       // souvisla rada prijemce po zapisu
    bool operator==(const AckFrame&) const = default;
};
struct PresenceFrame {
    PresenceState state = PresenceState::Available;
    std::string   note;
    uint64_t      changed_at = 0;   // s
    bool operator==(const PresenceFrame&) const = default;
};
struct TypingFrame {
    ConversationId conversation_id{};
    bool           active = false;
    bool operator==(const TypingFrame&) const = default;
};
struct ByeFrame {
    ByeReason reason = ByeReason::Shutdown;
    bool operator==(const ByeFrame&) const = default;
};
using Frame = std::variant<HelloFrame, SyncFrame, MessageFrame, AckFrame, PresenceFrame, TypingFrame, ByeFrame>;

// "hello", "sync", ... Vlakno: libovolne, RT-SAFE.
const char* frameTypeName(const Frame& frame) noexcept;

// Telo ramce (deterministicke CBOR, bez delky). Kontroluje tytez meze jako decodeFrame, takze plati
// encodeFrame(f).ok() <=> decodeFrame(encodeFrame(f).value()) vrati f. Chyba: InvalidArgument, text = refusalName.
Result<std::vector<uint8_t>> encodeFrame(const Frame& frame);
// Prisne dekodovani tela. Chyba: Format, text chyby je presne refusalName ("decode", "field", ...).
// Nekontroluje clenstvi, autora, hello_identity, sync_repeated, time_order ani rate - to dela ChatPeer.
Result<Frame> decodeFrame(ByteView body);
// 2 B big-endian delka + telo. Predpoklad: 1 <= body.size() <= kMaxFrameBytes.
std::vector<uint8_t> withLength(ByteView body);

// Sklada ramce z proudu bajtu (libovolne deleneho). Vlakno: jedno.
class FrameReader {
public:
    // Prida bajty. Chyba Format "frame_length": delka 0 nebo nad kMaxFrameBytes; pak uz vraci jen tuto chybu.
    Status feed(ByteView data);
    // Dalsi cele telo, nebo nullopt (zatim neni cele).
    std::optional<std::vector<uint8_t>> next();
    // Bajty cekajici na dokonceni ramce.
    size_t pending() const noexcept { return buffer_.size() - offset_; }

private:
    std::vector<uint8_t> buffer_;
    size_t               offset_ = 0;   // zacatek dalsiho necteneho ramce
    size_t               scanned_ = 0;  // konec poslednich celych ramcu s overenou delkou
    bool                 failed_ = false;
};

// Id konverzaci podle uctu. Chyba: InvalidArgument (user_id neni "u_" + 32 hex malymi, otisk neni 64 hex malymi,
// contact se stejnym uctem dvakrat), Internal (SHA-256).
// self = SHA-256("apchat-self/1" 0x00 user_id)[0..16]; contact = SHA-256("apchat-contact/2" 0x00 min(fpA,fpB) max(fpA,fpB))[0..16]
// nad OTISKY uzivatelskych klicu (surove bajty, `docs/contacts.md` kap. 1), poradi a, b nehraje roli.
bool                   isUserId(std::string_view user_id) noexcept;
bool                   isFingerprintHex(std::string_view text) noexcept;   // 64 hex malymi (clen konverzace contact)
Result<ConversationId> selfConversationId(std::string_view user_id);
Result<ConversationId> contactConversationId(const secure::Fingerprint& a, const secure::Fingerprint& b);
Result<ConversationId> contactConversationId(std::string_view fingerprint_hex_a, std::string_view fingerprint_hex_b);

// Znaky textu a poznamky. Predpoklad: platne UTF-8. note = false: zakazane U+0000-U+001F krome \t a \n
// a U+007F; note = true: zakazane vsechny U+0000-U+001F a U+007F. Delku kontroluje volajici.
bool        isAllowedText(std::string_view utf8, bool note) noexcept;
std::string normalizeNewlines(std::string_view text);   // "\r\n" a samotne "\r" -> "\n"

}  // namespace apchat
