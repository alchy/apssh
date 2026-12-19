// @component apchat_modules
// @purpose   Sans-I/O ReminderEngine (reminder.1): casove pripominky/budiky, opakovani Po-Ne, snooze, stavovy automat a strop 16 aktivnich/konverzace.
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

inline constexpr size_t   kMaxActiveRemindersPerConversation = 16;
inline constexpr size_t   kMaxReminderTextBytes              = 256;
inline constexpr uint64_t kDefaultReminderSnoozeMs           = 300000;    // 5 minut
inline constexpr uint64_t kMaxReminderSnoozeMs               = 86400000;  // 24 hodin

// Bitova maska dnu v tydnu (bity 0..6 = Po..Ne; 0 = jednorazovy budik).
inline constexpr uint8_t kWeekdayMon     = 1u << 0;
inline constexpr uint8_t kWeekdayTue     = 1u << 1;
inline constexpr uint8_t kWeekdayWed     = 1u << 2;
inline constexpr uint8_t kWeekdayThu     = 1u << 3;
inline constexpr uint8_t kWeekdayFri     = 1u << 4;
inline constexpr uint8_t kWeekdaySat     = 1u << 5;
inline constexpr uint8_t kWeekdaySun     = 1u << 6;
inline constexpr uint8_t kWeekdayMaskMax = 0x7Fu;

enum class ReminderOp : uint8_t { Offer, Accept, Decline, Ack, Cancel };
enum class ReminderState : uint8_t { Pending, Accepted, Ringing, Declined, Acknowledged, Cancelled };

const char*                  reminderOpName(ReminderOp op) noexcept;
std::optional<ReminderOp>    parseReminderOp(std::string_view name) noexcept;
const char*                  reminderStateName(ReminderState state) noexcept;
std::optional<ReminderState> parseReminderState(std::string_view name) noexcept;

// Hex konverze 16 B ReminderId (32 hex znaku, case-insensitive).
std::string               formatReminderIdHex(const ReminderId& id);
std::optional<ReminderId> parseReminderIdHex(std::string_view hex) noexcept;

// Vypocet nasledujiciho casu spusteni pro opakovany budik (bity 0..6 = Po..Ne).
Result<uint64_t> nextRepeatFireAtMs(uint64_t from_ms, uint8_t repeat_weekdays_mask);

// Obsah CBOR payloadu `reminder.1`.
struct ReminderPayload {
    ReminderId  reminder_id{};
    ReminderOp  op = ReminderOp::Offer;
    uint64_t    fire_at_ms = 0;            // UTC ms (0..kMaxTimeMsV2)
    std::string text;                      // 1..256 B UTF-8 bez ridicich znaku
    uint8_t     repeat_weekdays_mask = 0;  // bity 0..6 = Po..Ne; 0 = jednorazovy; platne <= 0x7F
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
    uint8_t       repeat_weekdays_mask = 0;  // bity 0..6 = Po..Ne; 0 = jednorazovy; platne <= 0x7F
    uint64_t      base_time_of_day_ms  = 0;  // puvodni denni cas (0..86399999 ms) pro opakovani po snooze
    uint64_t      snoozed_until_ms     = 0;  // UTC ms po snooze (0 = neodlozeno)

    uint64_t triggerAtMs() const noexcept { return fire_at_ms; }
    bool     isRepeating() const noexcept { return repeat_weekdays_mask != 0; }
    bool operator==(const ReminderRecord&) const = default;
};

using Reminder = ReminderRecord;

// Prisne deterministicke CBOR kodovani/dekodovani payloadu `reminder.1`.
Result<codec::CborValue> encodeReminderPayload(const ReminderPayload& payload);
Result<ReminderPayload>  decodeReminderPayload(const codec::CborValue& payload);

// 100 % sans-I/O spravce casovych pripominek/budiku (kind: "reminder.1").
// Striktni stavovy automat:
//   offer   -> Pending (nikdy rovnou Accepted!)
//   accept  -> Accepted (jen prijemce, z Pending)
//   decline -> Declined (jen prijemce, z Pending)
//   tick()  -> Accepted (fire_at_ms <= now_ms) -> Ringing
//   snooze()-> Ringing -> Accepted (fire_at_ms = now_ms + snooze_ms)
//   ack     -> Acknowledged (jednorazovy) nebo dalsi opakovani v Accepted (jen prijemce, z Accepted/Ringing)
//   cancel  -> Cancelled (jen odesilatel/navrhovatel, z Pending/Accepted/Ringing)
// Strop: max. 16 aktivnich (Pending + Accepted + Ringing) pripominek na konverzaci.
class ReminderEngine final : public IChatModule {
public:
    std::string_view capability() const noexcept override { return "reminder.1"; }
    bool             handlesKind(std::string_view kind) const noexcept override { return kind == "reminder.1"; }
    Status           onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) override;

    // Aplikuje overenou udalost pripominky v ramci konverzace.
    Status applyEvent(const ConversationId& conv_id, const UserFp& sender_user_fp,
                      const ReminderPayload& payload, uint64_t now_ms);

    // Prevede vsechny Accepted pripominky s fire_at_ms <= now_ms do stavu Ringing. Vrati jejich pocet.
    size_t tick(uint64_t now_ms);

    // Odlozi prave vyzvanejici (Ringing) budik zpet do Accepted s novym casem now_ms + snooze_ms (vychozi 5 min, max 24 h).
    Status snooze(const std::string& id, uint64_t now_ms, uint64_t snooze_ms = kDefaultReminderSnoozeMs);
    Status snooze(const ReminderId& id, uint64_t now_ms, uint64_t snooze_ms = kDefaultReminderSnoozeMs);
    Status snooze(const ConversationId& conv_id, const ReminderId& id, uint64_t now_ms,
                  uint64_t snooze_ms = kDefaultReminderSnoozeMs);

    // Vrati nejblizsi nadchazejici nebo prave vyzvanejici budik pro horni listu GUI.
    // Ringing ma vzdy prednost, jinak nejmensi fire_at_ms (z Accepted).
    std::optional<Reminder> nextActiveReminder() const;
    std::optional<Reminder> nextActiveReminder(const ConversationId& conv_id) const;

    const ReminderRecord*       findReminder(const ConversationId& conv_id, const ReminderId& id) const noexcept;
    std::vector<ReminderRecord> listReminders(const ConversationId& conv_id) const;
    size_t                      activeCount(const ConversationId& conv_id) const noexcept;

    // Obnova perzistovaneho zaznamu pri restartu bez zmeny casu a opakovane validace prechodu.
    void restoreReminder(const ConversationId& conv_id, const ReminderRecord& rec);
    // Vrati vsechny evidovane pripominky napric konverzacemi (pro ukladani po tick/snooze).
    std::vector<std::pair<ConversationId, ReminderRecord>> allReminders() const;

private:
    static bool isActiveState(ReminderState state) noexcept;

    std::map<ConversationId, std::map<ReminderId, ReminderRecord>> conversations_;
};

}  // namespace apchat::v2
