// @component apchat_modules
// @purpose   Implementace ReminderEngine (reminder.1): CBOR kodek, opakovani Po-Ne, snooze, stavovy automat a limit 16 aktivnich pripominek.
// @depends   core, ap_codec
// @thread    any
#include <apchat/v2/reminder.h>

#include <ithaca/ap/codec/text.h>

#include <cstring>

namespace apchat::v2 {
namespace {

constexpr const char* kOpNames[]    = {"offer", "accept", "decline", "ack", "cancel"};
constexpr const char* kStateNames[] = {"pending", "accepted", "ringing", "declined", "acknowledged", "cancelled"};
constexpr uint64_t    kMsPerDay     = 86400000ull;

int hexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

Status validateReminderPayload(const ReminderPayload& p) {
    if (p.fire_at_ms > kMaxTimeMsV2) {
        return makeError(ErrorCode::InvalidArgument, "reminder: fire_at_ms out of range");
    }
    if (p.repeat_weekdays_mask > kWeekdayMaskMax) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid repeat_weekdays_mask");
    }
    if (p.text.empty() || p.text.size() > kMaxReminderTextBytes ||
        !codec::isValidUtf8(p.text) || !isAllowedTextV2(p.text, true)) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid text");
    }
    return okStatus();
}

bool isBetterNextActive(const ReminderRecord& candidate, const ReminderRecord& best) noexcept {
    const bool cand_ringing = (candidate.state == ReminderState::Ringing);
    const bool best_ringing = (best.state == ReminderState::Ringing);
    if (cand_ringing != best_ringing) {
        return cand_ringing;  // Ringing ma vzdy prednost.
    }
    if (candidate.fire_at_ms != best.fire_at_ms) {
        return candidate.fire_at_ms < best.fire_at_ms;
    }
    return candidate.reminder_id < best.reminder_id;
}

}  // namespace

const char* reminderOpName(ReminderOp op) noexcept {
    const auto idx = static_cast<size_t>(op);
    return idx < std::size(kOpNames) ? kOpNames[idx] : "unknown";
}

std::optional<ReminderOp> parseReminderOp(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kOpNames); ++i) {
        if (name == kOpNames[i]) return static_cast<ReminderOp>(i);
    }
    return std::nullopt;
}

const char* reminderStateName(ReminderState state) noexcept {
    const auto idx = static_cast<size_t>(state);
    return idx < std::size(kStateNames) ? kStateNames[idx] : "unknown";
}

std::optional<ReminderState> parseReminderState(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kStateNames); ++i) {
        if (name == kStateNames[i]) return static_cast<ReminderState>(i);
    }
    return std::nullopt;
}

std::string formatReminderIdHex(const ReminderId& id) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (uint8_t b : id) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::optional<ReminderId> parseReminderIdHex(std::string_view hex) noexcept {
    if (hex.size() != 32) return std::nullopt;
    ReminderId out{};
    for (size_t i = 0; i < 16; ++i) {
        const int hi = hexNibble(hex[2 * i]);
        const int lo = hexNibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

Result<uint64_t> nextRepeatFireAtMs(uint64_t from_ms, uint8_t repeat_weekdays_mask) {
    if (repeat_weekdays_mask == 0 || repeat_weekdays_mask > kWeekdayMaskMax) {
        return makeError(ErrorCode::InvalidArgument, "reminder: repeat_weekdays_mask must be in 1..0x7F");
    }
    if (from_ms > kMaxTimeMsV2) {
        return makeError(ErrorCode::InvalidArgument, "reminder: from_ms out of range");
    }
    // 1970-01-01 byl ctvrtek (bit 3 v mapovani 0=Po .. 6=Ne).
    const uint64_t day_num = from_ms / kMsPerDay;
    const uint64_t weekday = (day_num + 3u) % 7u;
    for (uint64_t delta = 1; delta <= 7; ++delta) {
        const uint64_t next_wd = (weekday + delta) % 7u;
        if ((repeat_weekdays_mask & (1u << next_wd)) != 0) {
            const uint64_t add_ms = delta * kMsPerDay;
            if (add_ms > kMaxTimeMsV2 - from_ms) {
                return makeError(ErrorCode::InvalidArgument, "reminder: next repeat overflows kMaxTimeMsV2");
            }
            return from_ms + add_ms;
        }
    }
    return makeError(ErrorCode::Internal, "reminder: unreachable weekday mask");
}

Result<codec::CborValue> encodeReminderPayload(const ReminderPayload& payload) {
    if (const Status st = validateReminderPayload(payload); !st.ok()) return st;

    codec::CborValue m = codec::CborValue::map();
    m.set("reminder_id", codec::CborValue::bytes(payload.reminder_id));
    m.set("op", codec::CborValue::text(reminderOpName(payload.op)));
    m.set("fire_at_ms", codec::CborValue::unsignedInteger(payload.fire_at_ms));
    m.set("text", codec::CborValue::text(payload.text));
    m.set("repeat_weekdays_mask", codec::CborValue::unsignedInteger(payload.repeat_weekdays_mask));
    return m;
}

Result<ReminderPayload> decodeReminderPayload(const codec::CborValue& payload) {
    if (!payload.isMap()) {
        return makeError(ErrorCode::Format, "reminder: payload must be CBOR map");
    }
    const bool has_4 = payload.hasExactKeys({"reminder_id", "op", "fire_at_ms", "text"});
    const bool has_5 = payload.hasExactKeys({"reminder_id", "op", "fire_at_ms", "text", "repeat_weekdays_mask"});
    if (!has_4 && !has_5) {
        return makeError(ErrorCode::Format, "reminder: invalid payload keys");
    }

    const auto* id_v   = payload.find("reminder_id");
    const auto* op_v   = payload.find("op");
    const auto* fire_v = payload.find("fire_at_ms");
    const auto* text_v = payload.find("text");
    if (!id_v->isBytesOfSize(16) || !op_v->isText() || !fire_v->isUnsigned() || !text_v->isText()) {
        return makeError(ErrorCode::Format, "reminder: invalid field types");
    }

    uint8_t repeat_mask = 0;
    if (has_5) {
        const auto* mask_v = payload.find("repeat_weekdays_mask");
        if (!mask_v->isUnsigned() || mask_v->asUnsigned() > kWeekdayMaskMax) {
            return makeError(ErrorCode::Format, "reminder: invalid repeat_weekdays_mask");
        }
        repeat_mask = static_cast<uint8_t>(mask_v->asUnsigned());
    }

    const auto op = parseReminderOp(op_v->asText());
    if (!op) {
        return makeError(ErrorCode::Format, "reminder: unknown op");
    }

    ReminderPayload out;
    std::memcpy(out.reminder_id.data(), id_v->asBytes().data(), 16);
    out.op                   = *op;
    out.fire_at_ms           = fire_v->asUnsigned();
    out.text                 = std::string(text_v->asText());
    out.repeat_weekdays_mask = repeat_mask;

    if (const Status st = validateReminderPayload(out); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return out;
}

bool ReminderEngine::isActiveState(ReminderState state) noexcept {
    return state == ReminderState::Pending ||
           state == ReminderState::Accepted ||
           state == ReminderState::Ringing;
}

Status ReminderEngine::applyEvent(const ConversationId& conv_id, const UserFp& sender_user_fp,
                                  const ReminderPayload& payload, uint64_t now_ms) {
    if (const Status st = validateReminderPayload(payload); !st.ok()) return st;

    if (payload.op == ReminderOp::Offer) {
        auto& conv_map = conversations_[conv_id];
        if (conv_map.find(payload.reminder_id) != conv_map.end()) {
            return makeError(ErrorCode::InvalidArgument, "reminder: duplicate reminder_id");
        }
        if (activeCount(conv_id) >= kMaxActiveRemindersPerConversation) {
            return makeError(ErrorCode::InvalidArgument, "reminder: max 16 active reminders per conversation");
        }
        ReminderRecord rec;
        rec.reminder_id          = payload.reminder_id;
        rec.proposer_user_fp     = sender_user_fp;
        rec.fire_at_ms           = payload.fire_at_ms;
        rec.text                 = payload.text;
        rec.state                = ReminderState::Pending;   // nikdy rovnou Accepted!
        rec.created_at_ms        = now_ms;
        rec.updated_at_ms        = now_ms;
        rec.repeat_weekdays_mask = payload.repeat_weekdays_mask;
        rec.base_time_of_day_ms  = payload.fire_at_ms % kMsPerDay;
        // Omez celkovy pocet uchovavanych zaznamu na konverzaci (pruning nejstarsich terminalnich proti DoS).
        constexpr size_t kMaxStoredRemindersPerConversation = 64;
        while (conv_map.size() >= kMaxStoredRemindersPerConversation) {
            auto oldest_terminal = conv_map.end();
            for (auto iter = conv_map.begin(); iter != conv_map.end(); ++iter) {
                if (isActiveState(iter->second.state)) continue;
                if (oldest_terminal == conv_map.end() ||
                    iter->second.updated_at_ms < oldest_terminal->second.updated_at_ms) {
                    oldest_terminal = iter;
                }
            }
            if (oldest_terminal == conv_map.end()) break;
            conv_map.erase(oldest_terminal);
        }
        conv_map.emplace(payload.reminder_id, std::move(rec));
        return okStatus();
    }

    // Pro ne-Offer operace nikdy nealokuj prazdnou polozku v `conversations_`.
    auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) {
        return makeError(ErrorCode::NotFound, "reminder: unknown reminder_id");
    }
    auto it = cit->second.find(payload.reminder_id);
    if (it == cit->second.end()) {
        return makeError(ErrorCode::NotFound, "reminder: unknown reminder_id");
    }

    ReminderRecord& rec = it->second;

    // V konverzaci "Ja - Poznamky" (self) je odesilatel i prijemce stejny ucet.
    const auto self_conv_id = selfConversationIdV2(sender_user_fp);
    const bool is_self_conv = self_conv_id.ok() && (self_conv_id.value() == conv_id);
    const bool is_proposer  = (sender_user_fp == rec.proposer_user_fp);

    switch (payload.op) {
        case ReminderOp::Accept:
            if (is_proposer && !is_self_conv) {
                return makeError(ErrorCode::VerificationFailed, "reminder: proposer cannot accept own offer");
            }
            if (rec.state != ReminderState::Pending) {
                return makeError(ErrorCode::InvalidArgument, "reminder: accept requires Pending state");
            }
            rec.state         = ReminderState::Accepted;
            rec.updated_at_ms = now_ms;
            return okStatus();

        case ReminderOp::Decline:
            if (is_proposer && !is_self_conv) {
                return makeError(ErrorCode::VerificationFailed, "reminder: proposer cannot decline own offer");
            }
            if (rec.state != ReminderState::Pending) {
                return makeError(ErrorCode::InvalidArgument, "reminder: decline requires Pending state");
            }
            rec.state         = ReminderState::Declined;
            rec.updated_at_ms = now_ms;
            return okStatus();

        case ReminderOp::Ack:
            if (is_proposer && !is_self_conv) {
                return makeError(ErrorCode::VerificationFailed, "reminder: proposer cannot ack own offer");
            }
            if (rec.state != ReminderState::Accepted && rec.state != ReminderState::Ringing) {
                return makeError(ErrorCode::InvalidArgument, "reminder: ack requires Accepted or Ringing state");
            }
            if (rec.repeat_weekdays_mask != 0) {
                // O(1) vypocet nasledujiciho opakovani se zachovanim puvodniho denniho casu (base_time_of_day_ms).
                uint64_t next_ms = 0;
                if (now_ms < rec.fire_at_ms) {
                    const uint64_t aligned_base = (rec.fire_at_ms / kMsPerDay) * kMsPerDay + rec.base_time_of_day_ms;
                    auto next = nextRepeatFireAtMs(aligned_base, rec.repeat_weekdays_mask);
                    if (!next.ok()) return next.error();
                    next_ms = next.value();
                } else {
                    const uint64_t day_num   = now_ms / kMsPerDay;
                    const uint64_t day_start = day_num * kMsPerDay;
                    const uint64_t candidate = day_start + rec.base_time_of_day_ms;
                    const uint64_t weekday   = (day_num + 3u) % 7u;
                    if (candidate > now_ms && candidate <= kMaxTimeMsV2 &&
                        (rec.repeat_weekdays_mask & (1u << weekday)) != 0) {
                        next_ms = candidate;
                    } else {
                        auto next = nextRepeatFireAtMs(candidate, rec.repeat_weekdays_mask);
                        if (!next.ok()) return next.error();
                        next_ms = next.value();
                    }
                }
                rec.fire_at_ms       = next_ms;
                rec.snoozed_until_ms = 0;
                rec.state            = ReminderState::Accepted;
                rec.updated_at_ms    = now_ms;
                return okStatus();
            }
            rec.snoozed_until_ms = 0;
            rec.state            = ReminderState::Acknowledged;
            rec.updated_at_ms    = now_ms;
            return okStatus();

        case ReminderOp::Cancel:
            if (!is_proposer) {
                return makeError(ErrorCode::VerificationFailed, "reminder: only proposer may cancel");
            }
            if (!isActiveState(rec.state)) {
                return makeError(ErrorCode::InvalidArgument, "reminder: cancel requires active state");
            }
            rec.snoozed_until_ms = 0;
            rec.state            = ReminderState::Cancelled;
            rec.updated_at_ms    = now_ms;
            return okStatus();

        case ReminderOp::Offer:
            break;
    }
    return makeError(ErrorCode::InvalidArgument, "reminder: unsupported op");
}

size_t ReminderEngine::tick(uint64_t now_ms) {
    size_t triggered = 0;
    for (auto& [_, conv_map] : conversations_) {
        for (auto& [__, rec] : conv_map) {
            if (rec.state == ReminderState::Accepted && rec.fire_at_ms <= now_ms) {
                rec.state         = ReminderState::Ringing;
                rec.updated_at_ms = now_ms;
                ++triggered;
            }
        }
    }
    return triggered;
}

Status ReminderEngine::snooze(const std::string& id, uint64_t now_ms, uint64_t snooze_ms) {
    const auto parsed = parseReminderIdHex(id);
    if (!parsed) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid hex reminder_id");
    }
    return snooze(*parsed, now_ms, snooze_ms);
}

Status ReminderEngine::snooze(const ReminderId& id, uint64_t now_ms, uint64_t snooze_ms) {
    if (snooze_ms == 0 || snooze_ms > kMaxReminderSnoozeMs ||
        now_ms > kMaxTimeMsV2 || snooze_ms > kMaxTimeMsV2 - now_ms) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid snooze parameters");
    }
    // Pri globalnim hledani dej vzdy prednost zaznamu ve stavu Ringing (prevence kolize ID mezi konverzacemi).
    ReminderRecord* ringing_match = nullptr;
    bool            found_any     = false;
    for (auto& [_, conv_map] : conversations_) {
        auto it = conv_map.find(id);
        if (it == conv_map.end()) continue;
        found_any = true;
        if (it->second.state == ReminderState::Ringing) {
            ringing_match = &it->second;
            break;
        }
    }
    if (ringing_match != nullptr) {
        ringing_match->state            = ReminderState::Accepted;
        ringing_match->fire_at_ms       = now_ms + snooze_ms;
        ringing_match->snoozed_until_ms = ringing_match->fire_at_ms;
        ringing_match->updated_at_ms    = now_ms;
        return okStatus();
    }
    if (found_any) {
        return makeError(ErrorCode::InvalidArgument, "reminder: snooze requires Ringing state");
    }
    return makeError(ErrorCode::NotFound, "reminder: unknown reminder_id");
}

Status ReminderEngine::snooze(const ConversationId& conv_id, const ReminderId& id,
                              uint64_t now_ms, uint64_t snooze_ms) {
    if (snooze_ms == 0 || snooze_ms > kMaxReminderSnoozeMs ||
        now_ms > kMaxTimeMsV2 || snooze_ms > kMaxTimeMsV2 - now_ms) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid snooze parameters");
    }
    auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) {
        return makeError(ErrorCode::NotFound, "reminder: unknown reminder_id");
    }
    auto it = cit->second.find(id);
    if (it == cit->second.end()) {
        return makeError(ErrorCode::NotFound, "reminder: unknown reminder_id");
    }
    ReminderRecord& rec = it->second;
    if (rec.state != ReminderState::Ringing) {
        return makeError(ErrorCode::InvalidArgument, "reminder: snooze requires Ringing state");
    }
    rec.state            = ReminderState::Accepted;
    rec.fire_at_ms       = now_ms + snooze_ms;
    rec.snoozed_until_ms = rec.fire_at_ms;
    rec.updated_at_ms    = now_ms;
    return okStatus();
}

std::optional<Reminder> ReminderEngine::nextActiveReminder() const {
    std::optional<Reminder> best;
    for (const auto& [_, conv_map] : conversations_) {
        for (const auto& [__, rec] : conv_map) {
            if (rec.state != ReminderState::Ringing && rec.state != ReminderState::Accepted) {
                continue;
            }
            if (!best.has_value() || isBetterNextActive(rec, *best)) {
                best = rec;
            }
        }
    }
    return best;
}

std::optional<Reminder> ReminderEngine::nextActiveReminder(const ConversationId& conv_id) const {
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return std::nullopt;
    std::optional<Reminder> best;
    for (const auto& [_, rec] : cit->second) {
        if (rec.state != ReminderState::Ringing && rec.state != ReminderState::Accepted) {
            continue;
        }
        if (!best.has_value() || isBetterNextActive(rec, *best)) {
            best = rec;
        }
    }
    return best;
}

Status ReminderEngine::onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) {
    auto dec = decodeReminderPayload(env.payload);
    if (!dec.ok()) return dec.error();

    const Status st = applyEvent(env.envelope.conversation_id, env.sender_user_fp,
                                 dec.value(), env.envelope.sent_at_ms);
    if (!st.ok()) return st;

    std::string ev = "reminder_";
    ev += reminderOpName(dec.value().op);
    const ReminderRecord* stored = findReminder(env.envelope.conversation_id, dec.value().reminder_id);
    const std::string detail = stored != nullptr ? stored->text : dec.value().text;
    ctx.emit("reminder.1", std::move(ev), env.envelope.conversation_id, detail);
    return okStatus();
}

const ReminderRecord* ReminderEngine::findReminder(const ConversationId& conv_id,
                                                   const ReminderId& id) const noexcept {
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return nullptr;
    const auto rit = cit->second.find(id);
    if (rit == cit->second.end()) return nullptr;
    return &rit->second;
}

std::vector<ReminderRecord> ReminderEngine::listReminders(const ConversationId& conv_id) const {
    std::vector<ReminderRecord> out;
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return out;
    out.reserve(cit->second.size());
    for (const auto& [_, rec] : cit->second) {
        out.push_back(rec);
    }
    return out;
}

size_t ReminderEngine::activeCount(const ConversationId& conv_id) const noexcept {
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return 0;
    size_t count = 0;
    for (const auto& [_, rec] : cit->second) {
        if (isActiveState(rec.state)) ++count;
    }
    return count;
}

void ReminderEngine::restoreReminder(const ConversationId& conv_id, const ReminderRecord& rec) {
    conversations_[conv_id][rec.reminder_id] = rec;
}

std::vector<std::pair<ConversationId, ReminderRecord>> ReminderEngine::allReminders() const {
    std::vector<std::pair<ConversationId, ReminderRecord>> out;
    for (const auto& [cid, conv_map] : conversations_) {
        for (const auto& [_, rec] : conv_map) {
            out.emplace_back(cid, rec);
        }
    }
    return out;
}

}  // namespace apchat::v2
