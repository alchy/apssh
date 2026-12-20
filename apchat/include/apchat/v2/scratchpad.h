// @component apchat_modules
// @purpose   Sans-I/O engine sdilenych Scratch-padu (scratchpad.1): 32 padu/konverzace, 64 KiB, hranice slov, Lamportuv citac a kruhovy buffer revizi.
// @depends   core, ap_codec, apchat_protocol_v2
// @thread    any
#pragma once

#include <apchat/v2/frames.h>
#include <apchat/v2/module.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/core/result.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using PadId = std::array<uint8_t, 16>;

inline constexpr size_t   kMaxPadsPerConversation   = 32;
inline constexpr size_t   kMaxPadTitleBytes         = 128;
inline constexpr size_t   kMaxPadTextBytes          = 49152;   // 48 KiB (vejde se do 1 ramce 65519 B)
inline constexpr size_t   kMaxPadRevisions          = 32;
inline constexpr uint64_t kMaxScratchpadLamportJump = 1024;    // L-20: ochrana proti UINT64_MAX clock poisoning

enum class ScratchpadOp : uint8_t { Create, Edit, Rename, Delete };

const char*                 scratchpadOpName(ScratchpadOp op) noexcept;
std::optional<ScratchpadOp> parseScratchpadOp(std::string_view name) noexcept;

// Lamportova verze padu: totalni deterministicke usporadani (counter, origin_device_id).
struct LamportVersion {
    uint64_t counter = 0;
    uint64_t parent_counter = 0;
    DeviceId origin_device_id{};

    bool operator==(const LamportVersion&) const = default;
    // Vrati true, pokud `this` deterministicky vitezi nad `other`.
    bool winsOver(const LamportVersion& other) const noexcept;
};

struct PadRevision {
    LamportVersion version;
    std::string    title;
    std::string    text;
    uint64_t       updated_at_ms = 0;
    bool           conflict_overwritten = false;
    bool operator==(const PadRevision&) const = default;
};

struct ScratchpadState {
    PadId                   pad_id{};
    std::string             title;
    std::string             text;
    LamportVersion          version;           // nejvyssi znama verze padu (pro parent_counter)
    LamportVersion          title_version;     // LWW registr pro title
    LamportVersion          text_version;      // LWW registr pro text
    LamportVersion          deleted_version;   // LWW registr pro deleted
    uint64_t                updated_at_ms = 0;
    bool                    deleted = false;
    std::deque<PadRevision> revisions;         // kruhovy buffer, max kMaxPadRevisions (32)
};

// Obsah payloadu `scratchpad.1`.
struct ScratchpadUpdate {
    ScratchpadOp   op = ScratchpadOp::Edit;
    PadId          pad_id{};
    LamportVersion version;
    std::string    title;
    std::string    text;
    uint64_t       updated_at_ms = 0;
};

struct ScratchpadApplyResult {
    bool applied = false;            // zmenil se aktualni stav padu?
    bool conflict_detected = false;  // doslo k soubeznemu konfliktu (prepsana verze ulozena do revizi)?
    bool duplicate = false;          // stejna verze uz byla zpracovana
};

// Detekce hranice slov pro odesilani/verzovani editaci bez pulek slov.
bool isWordBoundary(std::string_view prev_text, std::string_view next_text) noexcept;

// CBOR kodovani/dekodovani payloadu `scratchpad.1`.
Result<codec::CborValue> encodeScratchpadPayload(const ScratchpadUpdate& update);
Result<ScratchpadUpdate> decodeScratchpadPayload(const codec::CborValue& payload,
                                                 const DeviceId& origin_device_id,
                                                 uint64_t sent_at_ms);

// Sans-I/O spravce sdilenych Scratch-padu per konverzace.
class ScratchpadEngine final : public IChatModule {
public:
    std::string_view capability() const noexcept override { return "scratchpad.1"; }
    bool             handlesKind(std::string_view kind) const noexcept override { return kind == "scratchpad.1"; }
    Status           onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) override;

    // Aplikuje overenou aktualizaci padu (lokalni i vzdalenou).
    Result<ScratchpadApplyResult> applyUpdate(const ConversationId& conv_id, const ScratchpadUpdate& update);

    // Pomocniky pro tvorbu lokalnich aktualizaci s korektnim Lamportovym citacem.
    Result<ScratchpadUpdate> makeCreate(const ConversationId& conv_id, const PadId& pad_id,
                                        const DeviceId& self_device_id, std::string_view title,
                                        std::string_view initial_text, uint64_t now_ms) const;
    Result<ScratchpadUpdate> makeEdit(const ConversationId& conv_id, const PadId& pad_id,
                                      const DeviceId& self_device_id, std::string_view new_text,
                                      uint64_t now_ms) const;
    Result<ScratchpadUpdate> makeRename(const ConversationId& conv_id, const PadId& pad_id,
                                        const DeviceId& self_device_id, std::string_view new_title,
                                        uint64_t now_ms) const;
    Result<ScratchpadUpdate> makeDelete(const ConversationId& conv_id, const PadId& pad_id,
                                        const DeviceId& self_device_id, uint64_t now_ms) const;

    const ScratchpadState*       findPad(const ConversationId& conv_id, const PadId& pad_id) const noexcept;
    std::vector<ScratchpadState> listPads(const ConversationId& conv_id) const;
    size_t                       padCount(const ConversationId& conv_id) const noexcept;

    // Obnova perzistovaneho padu (vcetne revizi) pri restartu.
    void restorePad(const ConversationId& conv_id, ScratchpadState state);

private:
    static void pushRevision(ScratchpadState& pad, PadRevision rev);

    std::map<ConversationId, std::map<PadId, ScratchpadState>> conversations_;
};

}  // namespace apchat::v2
