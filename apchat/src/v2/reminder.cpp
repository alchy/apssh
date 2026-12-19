// @component apchat_modules
// @purpose   Implementace ReminderEngine (reminder.1): CBOR kodek, striktni stavovy automat a limit 16 aktivnich pripominek.
// @depends   core, ap_codec
// @thread    any
#include <apchat/v2/reminder.h>

#include <ithaca/ap/codec/text.h>

#include <cstring>

namespace apchat::v2 {
namespace {

constexpr const char* kOpNames[]    = {"offer", "accept", "decline", "ack", "cancel"};
constexpr const char* kStateNames[] = {"pending", "accepted", "declined", "acknowledged", "cancelled"};

Status validateReminderPayload(const ReminderPayload& p) {
    if (p.fire_at_ms > kMaxTimeMsV2) {
        return makeError(ErrorCode::InvalidArgument, "reminder: fire_at_ms out of range");
    }
    if (p.text.empty() || p.text.size() > kMaxReminderTextBytes ||
        !codec::isValidUtf8(p.text) || !isAllowedTextV2(p.text, true)) {
        return makeError(ErrorCode::InvalidArgument, "reminder: invalid text");
    }
    return okStatus();
}

}  // namespace

const char* reminderOpName(ReminderOp op) noexcept {
    return kOpNames[static_cast<size_t>(op)];
}

std::optional<ReminderOp> parseReminderOp(std::string_view name) noexcept {
    for (size_t i = 0; i < 5; ++i) {
        if (name == kOpNames[i]) return static_cast<ReminderOp>(i);
    }
    return std::nullopt;
}

const char* reminderStateName(ReminderState state) noexcept {
    return kStateNames[static_cast<size_t>(state)];
}

std::optional<ReminderState> parseReminderState(std::string_view name) noexcept {
    for (size_t i = 0; i < 5; ++i) {
        if (name == kStateNames[i]) return static_cast<ReminderState>(i);
    }
    return std::nullopt;
}

Result<codec::CborValue> encodeReminderPayload(const ReminderPayload& payload) {
    if (const Status st = validateReminderPayload(payload); !st.ok()) return st;

    codec::CborValue m = codec::CborValue::map();
    m.set("reminder_id", codec::CborValue::bytes(payload.reminder_id));
    m.set("op", codec::CborValue::text(reminderOpName(payload.op)));
    m.set("fire_at_ms", codec::CborValue::unsignedInteger(payload.fire_at_ms));
    m.set("text", codec::CborValue::text(payload.text));
    return m;
}

Result<ReminderPayload> decodeReminderPayload(const codec::CborValue& payload) {
    if (!payload.isMap() || !payload.hasExactKeys({"reminder_id", "op", "fire_at_ms", "text"})) {
        return makeError(ErrorCode::Format, "reminder: invalid payload keys");
    }

    const auto* id_v   = payload.find("reminder_id");
    const auto* op_v   = payload.find("op");
    const auto* fire_v = payload.find("fire_at_ms");
    const auto* text_v = payload.find("text");
    if (!id_v->isBytesOfSize(16) || !op_v->isText() || !fire_v->isUnsigned() || !text_v->isText()) {
        return makeError(ErrorCode::Format, "reminder: invalid field types");
    }

    const auto op = parseReminderOp(op_v->asText());
    if (!op) {
        return makeError(ErrorCode::Format, "reminder: unknown op");
    }

    ReminderPayload out;
    std::memcpy(out.reminder_id.data(), id_v->asBytes().data(), 16);
    out.op         = *op;
    out.fire_at_ms = fire_v->asUnsigned();
    out.text       = std::string(text_v->asText());

    if (const Status st = validateReminderPayload(out); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return out;
}

bool ReminderEngine::isActiveState(ReminderState state) noexcept {
    return state == ReminderState::Pending || state == ReminderState::Accepted;
}

Status ReminderEngine::applyEvent(const ConversationId& conv_id, const UserFp& sender_user_fp,
                                  const ReminderPayload& payload, uint64_t now_ms) {
    if (const Status st = validateReminderPayload(payload); !st.ok()) return st;

    auto& conv_map = conversations_[conv_id];
    auto  it       = conv_map.find(payload.reminder_id);

    if (payload.op == ReminderOp::Offer) {
        if (it != conv_map.end()) {
            return makeError(ErrorCode::InvalidArgument, "reminder: duplicate reminder_id");
        }
        if (activeCount(conv_id) >= kMaxActiveRemindersPerConversation) {
            return makeError(ErrorCode::InvalidArgument, "reminder: max 16 active reminders per conversation");
        }
        ReminderRecord rec;
        rec.reminder_id      = payload.reminder_id;
        rec.proposer_user_fp = sender_user_fp;
        rec.fire_at_ms       = payload.fire_at_ms;
        rec.text             = payload.text;
        rec.state            = ReminderState::Pending;   // nikdy rovnou Accepted!
        rec.created_at_ms    = now_ms;
        rec.updated_at_ms    = now_ms;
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

    if (it == conv_map.end()) {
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
            if (rec.state != ReminderState::Accepted) {
                return makeError(ErrorCode::InvalidArgument, "reminder: ack requires Accepted state");
            }
            rec.state         = ReminderState::Acknowledged;
            rec.updated_at_ms = now_ms;
            return okStatus();

        case ReminderOp::Cancel:
            if (!is_proposer) {
                return makeError(ErrorCode::VerificationFailed, "reminder: only proposer may cancel");
            }
            if (!isActiveState(rec.state)) {
                return makeError(ErrorCode::InvalidArgument, "reminder: cancel requires active state");
            }
            rec.state         = ReminderState::Cancelled;
            rec.updated_at_ms = now_ms;
            return okStatus();

        case ReminderOp::Offer:
            break;
    }
    return makeError(ErrorCode::InvalidArgument, "reminder: unsupported op");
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

}  // namespace apchat::v2
