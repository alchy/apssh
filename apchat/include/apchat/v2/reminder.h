// @component apchat_modules
// @purpose   Sans-I/O ReminderEngine (reminder.1): casove pripominky/budiky, striktni stavovy automat a strop 16 aktivnich/konverzace.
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
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using ReminderId = std::array<uint8_t, 16>;

inline constexpr size_t kMaxActiveRemindersPerConversation = 16;
inline constexpr size_t kMaxReminderTextBytes              = 256;

enum class ReminderOp : uint8_t { Offer, Accept, Decline, Ack, Cancel };
enum class ReminderState : uint8_t { Pending, Accepted, Declined, Acknowledged, Cancelled };

const char*                  reminderOpName(ReminderOp op) noexcept;
std::optional<ReminderOp>    parseReminderOp(std::string_view name) noexcept;
const char*                  reminderStateName(ReminderState state) noexcept;
std::optional<ReminderState> parseReminderState(std::string_view name) noexcept;

// Obsah CBOR payloadu `reminder.1`.
struct ReminderPayload {
    ReminderId  reminder_id{};
    ReminderOp  op = ReminderOp::Offer;
    uint64_t    fire_at_ms = 0;   // UTC ms (0..kMaxTimeMsV2)
    std::string text;             // 1..256 B UTF-8 bez ridicich znaku
    bool operator==(const ReminderPayload&) const = default;
};

// Stav jedne pripominky v konverzaci.
struct ReminderRecord {
    ReminderId    reminder_id{};
    UserFp        proposer_user_fp{};
    uint64_t      fire_at_ms = 0;
    std::string   text;
    ReminderState state = ReminderState::Pending;
    uint64_t      created_at_ms = 0;
    uint64_t      updated_at_ms = 0;
    bool operator==(const ReminderRecord&) const = default;
};

// Prisne deterministicke CBOR kodovani/dekodovani payloadu `reminder.1`.
Result<codec::CborValue> encodeReminderPayload(const ReminderPayload& payload);
Result<ReminderPayload>  decodeReminderPayload(const codec::CborValue& payload);

// 100 % sans-I/O spravce casovych pripominek/budiku (kind: "reminder.1").
// Striktni stavovy automat:
//   offer   -> Pending (nikdy rovnou Accepted!)
//   accept  -> Accepted (jen prijemce, z Pending)
//   decline -> Declined (jen prijemce, z Pending)
//   ack     -> Acknowledged (jen prijemce, z Accepted)
//   cancel  -> Cancelled (jen odesilatel/navrhovatel, z Pending nebo Accepted)
// Strop: max. 16 aktivnich (Pending + Accepted) pripominek na konverzaci.
class ReminderEngine final : public IChatModule {
public:
    std::string_view capability() const noexcept override { return "reminder.1"; }
    bool             handlesKind(std::string_view kind) const noexcept override { return kind == "reminder.1"; }
    Status           onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) override;

    // Aplikuje overenou udalost pripominky v ramci konverzace.
    Status applyEvent(const ConversationId& conv_id, const UserFp& sender_user_fp,
                      const ReminderPayload& payload, uint64_t now_ms);

    const ReminderRecord*       findReminder(const ConversationId& conv_id, const ReminderId& id) const noexcept;
    std::vector<ReminderRecord> listReminders(const ConversationId& conv_id) const;
    size_t                      activeCount(const ConversationId& conv_id) const noexcept;

private:
    static bool isActiveState(ReminderState state) noexcept;

    std::map<ConversationId, std::map<ReminderId, ReminderRecord>> conversations_;
};

}  // namespace apchat::v2
