// @component apchat_modules
// @purpose   Implementace ScratchpadEngine (scratchpad.1): hranice slov, Lamportovy konflikty a kruhovy buffer revizi.
// @depends   core, ap_codec
// @thread    any
#include <apchat/v2/scratchpad.h>

#include <ithaca/ap/codec/text.h>

#include <cstring>

namespace apchat::v2 {
namespace {

constexpr const char* kOpNames[] = {"create", "edit", "rename", "delete"};

bool isDelimiterChar(char ch) noexcept {
    switch (ch) {
        case ' ':
        case '\t':
        case '\n':
        case '\r':
        case '.':
        case ',':
        case ';':
        case ':':
        case '!':
        case '?':
        case '(':
        case ')':
        case '[':
        case ']':
        case '{':
        case '}':
        case '"':
        case '\'':
        case '/':
        case '\\':
        case '-':
            return true;
        default:
            return false;
    }
}

Status validateUpdate(const ScratchpadUpdate& u) {
    if (u.version.counter < 1 || u.version.counter > kMaxSeqV2 || u.version.parent_counter > kMaxSeqV2) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: invalid Lamport counter");
    }
    if (u.version.parent_counter >= u.version.counter) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: parent_counter must be < counter");
    }
    if (u.title.size() > kMaxPadTitleBytes || !codec::isValidUtf8(u.title) || !isAllowedTextV2(u.title, true)) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: invalid title");
    }
    if (u.text.size() > kMaxPadTextBytes || !codec::isValidUtf8(u.text) || !isAllowedTextV2(u.text, false)) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: invalid text");
    }
    if ((u.op == ScratchpadOp::Create || u.op == ScratchpadOp::Rename) && u.title.empty()) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: title required");
    }
    return okStatus();
}

}  // namespace

const char* scratchpadOpName(ScratchpadOp op) noexcept {
    return kOpNames[static_cast<size_t>(op)];
}

std::optional<ScratchpadOp> parseScratchpadOp(std::string_view name) noexcept {
    for (size_t i = 0; i < 4; ++i) {
        if (name == kOpNames[i]) return static_cast<ScratchpadOp>(i);
    }
    return std::nullopt;
}

bool LamportVersion::winsOver(const LamportVersion& other) const noexcept {
    if (counter != other.counter) return counter > other.counter;
    return origin_device_id > other.origin_device_id;
}

bool isWordBoundary(std::string_view prev_text, std::string_view next_text) noexcept {
    if (prev_text == next_text) return false;
    if (next_text.empty()) return true;

    // Najdeme spolecny prefix a spolecny sufix, abychom hodnotili jen skutecne zmeneny usek.
    const size_t min_len = std::min(prev_text.size(), next_text.size());
    size_t prefix = 0;
    while (prefix < min_len && prev_text[prefix] == next_text[prefix]) ++prefix;

    size_t suffix = 0;
    while (suffix < (min_len - prefix) &&
           prev_text[prev_text.size() - 1 - suffix] == next_text[next_text.size() - 1 - suffix]) {
        ++suffix;
    }

    const std::string_view removed  = prev_text.substr(prefix, prev_text.size() - prefix - suffix);
    const std::string_view inserted = next_text.substr(prefix, next_text.size() - prefix - suffix);

    for (const char ch : inserted) {
        if (isDelimiterChar(ch)) return true;
    }
    for (const char ch : removed) {
        if (isDelimiterChar(ch)) return true;
    }
    return false;
}

Result<codec::CborValue> encodeScratchpadPayload(const ScratchpadUpdate& update) {
    if (const Status st = validateUpdate(update); !st.ok()) return st;
    codec::CborValue m = codec::CborValue::map();
    m.set("op", codec::CborValue::text(scratchpadOpName(update.op)));
    m.set("pad_id", codec::CborValue::bytes(update.pad_id));
    m.set("counter", codec::CborValue::unsignedInteger(update.version.counter));
    m.set("parent_counter", codec::CborValue::unsignedInteger(update.version.parent_counter));
    m.set("title", codec::CborValue::text(update.title));
    m.set("text", codec::CborValue::text(update.text));
    return m;
}

Result<ScratchpadUpdate> decodeScratchpadPayload(const codec::CborValue& payload,
                                                 const DeviceId& origin_device_id,
                                                 uint64_t sent_at_ms) {
    if (!payload.isMap() || !payload.hasExactKeys({"op", "pad_id", "counter", "parent_counter", "title", "text"})) {
        return makeError(ErrorCode::Format, "scratchpad: invalid payload keys");
    }
    const auto* op_v = payload.find("op");
    const auto* id_v = payload.find("pad_id");
    const auto* cnt_v = payload.find("counter");
    const auto* par_v = payload.find("parent_counter");
    const auto* title_v = payload.find("title");
    const auto* text_v = payload.find("text");
    if (!op_v->isText() || !id_v->isBytesOfSize(16) || !cnt_v->isUnsigned() || !par_v->isUnsigned() ||
        !title_v->isText() || !text_v->isText()) {
        return makeError(ErrorCode::Format, "scratchpad: invalid field types");
    }
    const auto op = parseScratchpadOp(op_v->asText());
    if (!op) return makeError(ErrorCode::Format, "scratchpad: unknown op");

    ScratchpadUpdate u;
    u.op = *op;
    std::memcpy(u.pad_id.data(), id_v->asBytes().data(), 16);
    u.version.counter = cnt_v->asUnsigned();
    u.version.parent_counter = par_v->asUnsigned();
    u.version.origin_device_id = origin_device_id;
    u.title = std::string(title_v->asText());
    u.text = std::string(text_v->asText());
    u.updated_at_ms = sent_at_ms;

    if (const Status st = validateUpdate(u); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return u;
}

void ScratchpadEngine::pushRevision(ScratchpadState& pad, PadRevision rev) {
    if (pad.revisions.size() >= kMaxPadRevisions) {
        pad.revisions.pop_front();
    }
    pad.revisions.push_back(std::move(rev));
}

Result<ScratchpadApplyResult> ScratchpadEngine::applyUpdate(const ConversationId& conv_id,
                                                            const ScratchpadUpdate& update) {
    if (const Status st = validateUpdate(update); !st.ok()) return st;

    auto& conv_pads = conversations_[conv_id];
    auto it = conv_pads.find(update.pad_id);

    const uint64_t local_lamport = (it == conv_pads.end()) ? uint64_t{0} : it->second.version.counter;
    if (update.version.counter > local_lamport &&
        (update.version.counter - local_lamport) > kMaxScratchpadLamportJump) {
        return makeError(ErrorCode::InvalidArgument,
                         "scratchpad: Lamport clock jump exceeds allowed window (1024)");
    }

    if (it == conv_pads.end()) {
        // Novy pad: kontrola stropu 32 padu na konverzaci.
        if (conv_pads.size() >= kMaxPadsPerConversation) {
            return makeError(ErrorCode::InvalidArgument, "scratchpad: max 32 pads per conversation");
        }
        ScratchpadState state;
        state.pad_id = update.pad_id;
        state.version = update.version;
        state.updated_at_ms = update.updated_at_ms;
        if (update.op == ScratchpadOp::Create) {
            state.title = update.title;
            state.text = update.text;
            state.deleted = false;
            state.title_version = update.version;
            state.text_version = update.version;
            state.deleted_version = update.version;
        } else if (update.op == ScratchpadOp::Edit) {
            state.text = update.text;
            state.text_version = update.version;
        } else if (update.op == ScratchpadOp::Rename) {
            state.title = update.title;
            state.title_version = update.version;
        } else if (update.op == ScratchpadOp::Delete) {
            state.deleted = true;
            state.deleted_version = update.version;
        }
        conv_pads.emplace(update.pad_id, std::move(state));
        return ScratchpadApplyResult{true, false, false};
    }

    ScratchpadState& pad = it->second;

    auto sameVersion = [](const LamportVersion& a, const LamportVersion& b) noexcept {
        return a.counter == b.counter && a.origin_device_id == b.origin_device_id;
    };

    // Idempotentni duplikat na cilovem registru (nebo celem padu).
    if ((update.op == ScratchpadOp::Create && sameVersion(pad.title_version, update.version) &&
         sameVersion(pad.text_version, update.version) && sameVersion(pad.deleted_version, update.version)) ||
        (update.op == ScratchpadOp::Edit && sameVersion(pad.text_version, update.version)) ||
        (update.op == ScratchpadOp::Rename && sameVersion(pad.title_version, update.version)) ||
        (update.op == ScratchpadOp::Delete && sameVersion(pad.deleted_version, update.version))) {
        return ScratchpadApplyResult{false, false, true};
    }

    // Oddelene per-field Lamportovy LWW registry pro 100 % komutativni konvergenci
    // pri soubehu Edit / Rename / Delete bez ohledu na poradi doruceni.
    bool applied = false;
    bool conflict_detected = false;
    const bool is_linear = (update.version.parent_counter == pad.version.counter) &&
                           (update.version.counter > pad.version.counter);

    auto applyField = [&](LamportVersion& field_ver, auto&& apply_fn) {
        if (field_ver.counter == 0 || update.version.winsOver(field_ver)) {
            const bool field_conflict = (field_ver.counter != 0) &&
                                        !(update.version.parent_counter == field_ver.counter &&
                                          update.version.counter > field_ver.counter);
            if (field_ver.counter != 0) {
                pushRevision(pad, PadRevision{field_ver, pad.title, pad.text, pad.updated_at_ms, field_conflict});
            }
            apply_fn();
            field_ver = update.version;
            applied = true;
            if (field_conflict) conflict_detected = true;
        } else if (!sameVersion(field_ver, update.version)) {
            pushRevision(pad, PadRevision{update.version, update.title, update.text, update.updated_at_ms, true});
            conflict_detected = true;
        }
    };

    if (update.op == ScratchpadOp::Create) {
        const PadRevision prev_snap{pad.version, pad.title, pad.text, pad.updated_at_ms, !is_linear};
        bool snap_pushed = false;
        auto pushOnce = [&]() {
            if (!snap_pushed && pad.version.counter != 0) {
                pushRevision(pad, prev_snap);
                snap_pushed = true;
            }
        };
        if (pad.title_version.counter == 0 || update.version.winsOver(pad.title_version)) {
            pushOnce();
            pad.title = update.title;
            pad.title_version = update.version;
            applied = true;
        }
        if (pad.text_version.counter == 0 || update.version.winsOver(pad.text_version)) {
            pushOnce();
            pad.text = update.text;
            pad.text_version = update.version;
            applied = true;
        }
        if (pad.deleted_version.counter == 0 || update.version.winsOver(pad.deleted_version)) {
            pushOnce();
            pad.deleted = false;
            pad.deleted_version = update.version;
            applied = true;
        }
        if (!applied) {
            pushRevision(pad, PadRevision{update.version, update.title, update.text, update.updated_at_ms, true});
            conflict_detected = true;
        } else if (!is_linear) {
            conflict_detected = true;
        }
    } else if (update.op == ScratchpadOp::Edit) {
        applyField(pad.text_version, [&]() { pad.text = update.text; });
    } else if (update.op == ScratchpadOp::Rename) {
        applyField(pad.title_version, [&]() { pad.title = update.title; });
    } else if (update.op == ScratchpadOp::Delete) {
        applyField(pad.deleted_version, [&]() { pad.deleted = true; });
    }

    if (update.version.winsOver(pad.version)) {
        pad.version = update.version;
        pad.updated_at_ms = update.updated_at_ms;
    }

    return ScratchpadApplyResult{applied, conflict_detected, false};
}

Status ScratchpadEngine::onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) {
    auto decoded = decodeScratchpadPayload(env.payload, env.envelope.origin_device_id, env.envelope.sent_at_ms);
    if (!decoded.ok()) return decoded.error();
    auto res = applyUpdate(env.envelope.conversation_id, decoded.value());
    if (!res.ok()) return res.error();

    if (res.value().conflict_detected) {
        ctx.emit("scratchpad.1", "pad_conflict", env.envelope.conversation_id, decoded.value().title);
    } else if (res.value().applied) {
        ctx.emit("scratchpad.1", "pad_updated", env.envelope.conversation_id, decoded.value().title);
    }
    return okStatus();
}

Result<ScratchpadUpdate> ScratchpadEngine::makeCreate(const ConversationId& conv_id, const PadId& pad_id,
                                                      const DeviceId& self_device_id, std::string_view title,
                                                      std::string_view initial_text, uint64_t now_ms) const {
    if (findPad(conv_id, pad_id) != nullptr) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: pad already exists");
    }
    if (padCount(conv_id) >= kMaxPadsPerConversation) {
        return makeError(ErrorCode::InvalidArgument, "scratchpad: max 32 pads per conversation");
    }
    ScratchpadUpdate u;
    u.op = ScratchpadOp::Create;
    u.pad_id = pad_id;
    u.version = LamportVersion{1, 0, self_device_id};
    u.title = std::string(title);
    u.text = std::string(initial_text);
    u.updated_at_ms = now_ms;
    if (const Status st = validateUpdate(u); !st.ok()) return st;
    return u;
}

Result<ScratchpadUpdate> ScratchpadEngine::makeEdit(const ConversationId& conv_id, const PadId& pad_id,
                                                    const DeviceId& self_device_id, std::string_view new_text,
                                                    uint64_t now_ms) const {
    const ScratchpadState* pad = findPad(conv_id, pad_id);
    if (pad == nullptr || pad->deleted) {
        return makeError(ErrorCode::NotFound, "scratchpad: pad not found");
    }
    ScratchpadUpdate u;
    u.op = ScratchpadOp::Edit;
    u.pad_id = pad_id;
    u.version = LamportVersion{pad->version.counter + 1, pad->version.counter, self_device_id};
    u.title = pad->title;
    u.text = std::string(new_text);
    u.updated_at_ms = now_ms;
    if (const Status st = validateUpdate(u); !st.ok()) return st;
    return u;
}

Result<ScratchpadUpdate> ScratchpadEngine::makeRename(const ConversationId& conv_id, const PadId& pad_id,
                                                      const DeviceId& self_device_id, std::string_view new_title,
                                                      uint64_t now_ms) const {
    const ScratchpadState* pad = findPad(conv_id, pad_id);
    if (pad == nullptr || pad->deleted) {
        return makeError(ErrorCode::NotFound, "scratchpad: pad not found");
    }
    ScratchpadUpdate u;
    u.op = ScratchpadOp::Rename;
    u.pad_id = pad_id;
    u.version = LamportVersion{pad->version.counter + 1, pad->version.counter, self_device_id};
    u.title = std::string(new_title);
    u.text = pad->text;
    u.updated_at_ms = now_ms;
    if (const Status st = validateUpdate(u); !st.ok()) return st;
    return u;
}

Result<ScratchpadUpdate> ScratchpadEngine::makeDelete(const ConversationId& conv_id, const PadId& pad_id,
                                                      const DeviceId& self_device_id, uint64_t now_ms) const {
    const ScratchpadState* pad = findPad(conv_id, pad_id);
    if (pad == nullptr) {
        return makeError(ErrorCode::NotFound, "scratchpad: pad not found");
    }
    ScratchpadUpdate u;
    u.op = ScratchpadOp::Delete;
    u.pad_id = pad_id;
    u.version = LamportVersion{pad->version.counter + 1, pad->version.counter, self_device_id};
    u.title = pad->title;
    u.text = pad->text;
    u.updated_at_ms = now_ms;
    if (const Status st = validateUpdate(u); !st.ok()) return st;
    return u;
}

const ScratchpadState* ScratchpadEngine::findPad(const ConversationId& conv_id, const PadId& pad_id) const noexcept {
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return nullptr;
    const auto pit = cit->second.find(pad_id);
    return pit == cit->second.end() ? nullptr : &pit->second;
}

std::vector<ScratchpadState> ScratchpadEngine::listPads(const ConversationId& conv_id) const {
    std::vector<ScratchpadState> out;
    const auto cit = conversations_.find(conv_id);
    if (cit == conversations_.end()) return out;
    out.reserve(cit->second.size());
    for (const auto& [_, pad] : cit->second) {
        out.push_back(pad);
    }
    return out;
}

size_t ScratchpadEngine::padCount(const ConversationId& conv_id) const noexcept {
    const auto cit = conversations_.find(conv_id);
    return cit == conversations_.end() ? 0 : cit->second.size();
}

void ScratchpadEngine::restorePad(const ConversationId& conv_id, ScratchpadState state) {
    while (state.revisions.size() > kMaxPadRevisions) {
        state.revisions.pop_front();
    }
    const PadId pid = state.pad_id;
    conversations_[conv_id][pid] = std::move(state);
}

}  // namespace apchat::v2
