// @component apchat
// @purpose   Ramce relace `chat`: jmena vyctu, kontrola mezi, koder a prisny dekoder CBOR, ramovani delkou, id konverzaci a znaky textu.
// @depends   crypto, ap_codec
// @thread    any
#include <apchat/chat_frames.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/crypto/hash.h>

#include <algorithm>
#include <cstring>

namespace apchat {
namespace {

using codec::CborValue;

constexpr const char* kKindNames[] = {"self", "contact"};
constexpr const char* kStateNames[] = {"available", "away", "busy"};
constexpr const char* kByeNames[] = {"idle", "shutdown", "disabled", "duplicate", "invalid", "version_incompatible", "limit", "timeout", "storage"};
constexpr const char* kRefusalNames[] = {"frame_length", "decode", "unknown_type", "field", "text", "have_order", "not_member",
                                         "conversation_kind", "origin", "hello_missing", "hello_repeated", "hello_identity",
                                         "version", "sync_repeated", "time_order", "rate"};

template <typename Enum, size_t N>
std::optional<Enum> parseName(const char* const (&names)[N], std::string_view name) noexcept {
    for (size_t i = 0; i < N; ++i) {
        if (name == names[i]) return static_cast<Enum>(i);
    }
    return std::nullopt;
}

template <size_t N>
CborValue bytesOf(const std::array<uint8_t, N>& value) {
    return CborValue::bytes(value);
}

template <size_t N>
bool readArray(const CborValue* value, std::array<uint8_t, N>& out) {
    if (value == nullptr || !value->isBytesOfSize(N)) return false;
    std::memcpy(out.data(), value->asBytes().data(), N);
    return true;
}

bool readUnsigned(const CborValue* value, uint64_t min, uint64_t max, uint64_t& out) {
    if (value == nullptr || !value->isUnsigned()) return false;
    out = value->asUnsigned();
    return out >= min && out <= max;
}

bool readText(const CborValue* value, std::string& out) {
    if (value == nullptr || !value->isText()) return false;
    out = std::string(value->asText());
    return true;
}

bool readBool(const CborValue* value, bool& out) {
    if (value == nullptr || !value->isBoolean()) return false;
    out = value->asBoolean();
    return true;
}

bool streamLess(const StreamSeq& left, const StreamSeq& right) {
    if (left.origin_device_id != right.origin_device_id) return left.origin_device_id < right.origin_device_id;
    return left.stream < right.stream;
}

// Meze jednoho ramce (spolecne pro koder a dekoder). nullopt = v poradku.
struct Check {
    std::optional<Refusal> operator()(const HelloFrame& frame) const {
        if (frame.protocol_versions.empty() || frame.protocol_versions.size() > kMaxVersions) return Refusal::Field;
        uint16_t previous = 0;
        for (const uint16_t version : frame.protocol_versions) {
            if (version == 0 || version <= previous) return Refusal::Field;
            previous = version;
        }
        return std::nullopt;
    }
    std::optional<Refusal> operator()(const SyncFrame& frame) const {
        for (const StreamSeq& item : frame.have) {
            if (item.seq < 1 || item.seq > kMaxSeq) return Refusal::Field;
        }
        if (frame.have.size() > kMaxHaveEntries) return Refusal::HaveOrder;
        for (size_t i = 1; i < frame.have.size(); ++i) {
            if (!streamLess(frame.have[i - 1], frame.have[i])) return Refusal::HaveOrder;
        }
        return std::nullopt;
    }
    std::optional<Refusal> operator()(const MessageFrame& frame) const {
        if (frame.seq < 1 || frame.seq > kMaxSeq || frame.sent_at_ms > kMaxTimeMs) return Refusal::Field;
        if (frame.text.empty() || frame.text.size() > kMaxTextBytes) return Refusal::Field;
        if (!codec::isValidUtf8(frame.text)) return Refusal::Decode;
        if (!isAllowedText(frame.text, false)) return Refusal::Text;
        return std::nullopt;
    }
    std::optional<Refusal> operator()(const AckFrame& frame) const {
        if (frame.received < 1 || frame.received > kMaxSeq || frame.have > kMaxSeq) return Refusal::Field;
        return std::nullopt;
    }
    std::optional<Refusal> operator()(const PresenceFrame& frame) const {
        if (frame.note.size() > kMaxNoteBytes || frame.changed_at > kMaxTimeSeconds) return Refusal::Field;
        if (!codec::isValidUtf8(frame.note)) return Refusal::Decode;
        if (!isAllowedText(frame.note, true)) return Refusal::Text;
        return std::nullopt;
    }
    std::optional<Refusal> operator()(const TypingFrame&) const { return std::nullopt; }
    std::optional<Refusal> operator()(const ByeFrame&) const { return std::nullopt; }
};

struct Encode {
    CborValue operator()(const HelloFrame& frame) const {
        CborValue versions = CborValue::array();
        for (const uint16_t version : frame.protocol_versions) versions.append(CborValue::unsignedInteger(version));
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("hello"));
        map.set("protocol_versions", std::move(versions));
        map.set("device_id", bytesOf(frame.device_id));
        return map;
    }
    CborValue operator()(const SyncFrame& frame) const {
        CborValue have = CborValue::array();
        for (const StreamSeq& item : frame.have) {
            CborValue entry = CborValue::map();
            entry.set("origin_device_id", bytesOf(item.origin_device_id));
            entry.set("stream", bytesOf(item.stream));
            entry.set("seq", CborValue::unsignedInteger(item.seq));
            have.append(std::move(entry));
        }
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("sync"));
        map.set("conversation_id", bytesOf(frame.conversation_id));
        map.set("kind", CborValue::text(conversationKindName(frame.kind)));
        map.set("have", std::move(have));
        map.set("more", CborValue::boolean(frame.more));
        return map;
    }
    CborValue operator()(const MessageFrame& frame) const {
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("message"));
        map.set("conversation_id", bytesOf(frame.conversation_id));
        map.set("origin_device_id", bytesOf(frame.origin_device_id));
        map.set("stream", bytesOf(frame.stream));
        map.set("seq", CborValue::unsignedInteger(frame.seq));
        map.set("sent_at_ms", CborValue::unsignedInteger(frame.sent_at_ms));
        map.set("text", CborValue::text(frame.text));
        return map;
    }
    CborValue operator()(const AckFrame& frame) const {
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("ack"));
        map.set("conversation_id", bytesOf(frame.conversation_id));
        map.set("origin_device_id", bytesOf(frame.origin_device_id));
        map.set("stream", bytesOf(frame.stream));
        map.set("received", CborValue::unsignedInteger(frame.received));
        map.set("have", CborValue::unsignedInteger(frame.have));
        return map;
    }
    CborValue operator()(const PresenceFrame& frame) const {
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("presence"));
        map.set("state", CborValue::text(presenceStateName(frame.state)));
        map.set("note", CborValue::text(frame.note));
        map.set("changed_at", CborValue::unsignedInteger(frame.changed_at));
        return map;
    }
    CborValue operator()(const TypingFrame& frame) const {
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("typing"));
        map.set("conversation_id", bytesOf(frame.conversation_id));
        map.set("active", CborValue::boolean(frame.active));
        return map;
    }
    CborValue operator()(const ByeFrame& frame) const {
        CborValue map = CborValue::map();
        map.set("type", CborValue::text("bye"));
        map.set("reason", CborValue::text(byeReasonName(frame.reason)));
        return map;
    }
};

Error refused(Refusal refusal) { return makeError(ErrorCode::Format, refusalName(refusal)); }

// Dekodovani podle typu; vraci ramec nebo duvod odmitnuti (pred kontrolou mezi).
using Parsed = std::variant<Frame, Refusal>;

Parsed parseHello(const CborValue& map) {
    if (!map.hasExactKeys({"type", "protocol_versions", "device_id"})) return Refusal::Field;
    HelloFrame frame;
    frame.protocol_versions.clear();
    const CborValue* versions = map.find("protocol_versions");
    if (!versions->isArray() || !readArray(map.find("device_id"), frame.device_id)) return Refusal::Field;
    for (size_t i = 0; i < versions->size(); ++i) {
        uint64_t version = 0;
        if (!readUnsigned(&versions->at(i), 1, 65535, version)) return Refusal::Field;
        frame.protocol_versions.push_back(static_cast<uint16_t>(version));
    }
    return Frame(std::move(frame));
}

Parsed parseSync(const CborValue& map) {
    if (!map.hasExactKeys({"type", "conversation_id", "kind", "have", "more"})) return Refusal::Field;
    SyncFrame   frame;
    std::string kind;
    const CborValue* have = map.find("have");
    if (!readArray(map.find("conversation_id"), frame.conversation_id) || !readText(map.find("kind"), kind) ||
        !have->isArray() || !readBool(map.find("more"), frame.more))
        return Refusal::Field;
    const std::optional<ConversationKind> parsed_kind = parseConversationKind(kind);
    if (!parsed_kind.has_value()) return Refusal::Field;
    frame.kind = *parsed_kind;
    if (have->size() > kMaxHaveEntries) return Refusal::HaveOrder;
    for (size_t i = 0; i < have->size(); ++i) {
        const CborValue& entry = have->at(i);
        if (!entry.hasExactKeys({"origin_device_id", "stream", "seq"})) return Refusal::Field;
        StreamSeq item;
        if (!readArray(entry.find("origin_device_id"), item.origin_device_id) || !readArray(entry.find("stream"), item.stream) ||
            !readUnsigned(entry.find("seq"), 1, kMaxSeq, item.seq))
            return Refusal::Field;
        frame.have.push_back(item);
    }
    return Frame(std::move(frame));
}

Parsed parseMessage(const CborValue& map) {
    if (!map.hasExactKeys({"type", "conversation_id", "origin_device_id", "stream", "seq", "sent_at_ms", "text"})) return Refusal::Field;
    MessageFrame frame;
    if (!readArray(map.find("conversation_id"), frame.conversation_id) || !readArray(map.find("origin_device_id"), frame.origin_device_id) ||
        !readArray(map.find("stream"), frame.stream) || !readUnsigned(map.find("seq"), 1, kMaxSeq, frame.seq) ||
        !readUnsigned(map.find("sent_at_ms"), 0, kMaxTimeMs, frame.sent_at_ms) || !readText(map.find("text"), frame.text))
        return Refusal::Field;
    return Frame(std::move(frame));
}

Parsed parseAck(const CborValue& map) {
    if (!map.hasExactKeys({"type", "conversation_id", "origin_device_id", "stream", "received", "have"})) return Refusal::Field;
    AckFrame frame;
    if (!readArray(map.find("conversation_id"), frame.conversation_id) || !readArray(map.find("origin_device_id"), frame.origin_device_id) ||
        !readArray(map.find("stream"), frame.stream) || !readUnsigned(map.find("received"), 1, kMaxSeq, frame.received) ||
        !readUnsigned(map.find("have"), 0, kMaxSeq, frame.have))
        return Refusal::Field;
    return Frame(frame);
}

Parsed parsePresence(const CborValue& map) {
    if (!map.hasExactKeys({"type", "state", "note", "changed_at"})) return Refusal::Field;
    PresenceFrame frame;
    std::string   state;
    if (!readText(map.find("state"), state) || !readText(map.find("note"), frame.note) ||
        !readUnsigned(map.find("changed_at"), 0, kMaxTimeSeconds, frame.changed_at))
        return Refusal::Field;
    const std::optional<PresenceState> parsed = parsePresenceState(state);
    if (!parsed.has_value()) return Refusal::Field;
    frame.state = *parsed;
    return Frame(std::move(frame));
}

Parsed parseTyping(const CborValue& map) {
    if (!map.hasExactKeys({"type", "conversation_id", "active"})) return Refusal::Field;
    TypingFrame frame;
    if (!readArray(map.find("conversation_id"), frame.conversation_id) || !readBool(map.find("active"), frame.active))
        return Refusal::Field;
    return Frame(frame);
}

Parsed parseBye(const CborValue& map) {
    if (!map.hasExactKeys({"type", "reason"})) return Refusal::Field;
    std::string reason;
    if (!readText(map.find("reason"), reason)) return Refusal::Field;
    const std::optional<ByeReason> parsed = parseByeReason(reason);
    if (!parsed.has_value()) return Refusal::Field;
    return Frame(ByeFrame{*parsed});
}

bool isLowerHex(char c) noexcept { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }

}  // namespace

const char* conversationKindName(ConversationKind kind) noexcept { return kKindNames[static_cast<size_t>(kind)]; }
const char* presenceStateName(PresenceState state) noexcept { return kStateNames[static_cast<size_t>(state)]; }
const char* byeReasonName(ByeReason reason) noexcept { return kByeNames[static_cast<size_t>(reason)]; }
const char* refusalName(Refusal refusal) noexcept { return kRefusalNames[static_cast<size_t>(refusal)]; }
std::optional<ConversationKind> parseConversationKind(std::string_view name) noexcept { return parseName<ConversationKind>(kKindNames, name); }
std::optional<PresenceState> parsePresenceState(std::string_view name) noexcept { return parseName<PresenceState>(kStateNames, name); }
std::optional<ByeReason> parseByeReason(std::string_view name) noexcept { return parseName<ByeReason>(kByeNames, name); }

const char* frameTypeName(const Frame& frame) noexcept {
    static constexpr const char* kNames[] = {"hello", "sync", "message", "ack", "presence", "typing", "bye"};
    return kNames[frame.index()];
}

Result<std::vector<uint8_t>> encodeFrame(const Frame& frame) {
    const std::optional<Refusal> problem = std::visit(Check{}, frame);
    if (problem.has_value()) return makeError(ErrorCode::InvalidArgument, refusalName(*problem));
    std::vector<uint8_t> body = codec::encodeCbor(std::visit(Encode{}, frame));
    if (body.size() > kMaxFrameBytes) return makeError(ErrorCode::InvalidArgument, refusalName(Refusal::FrameLength));
    return body;
}

Result<Frame> decodeFrame(ByteView body) {
    if (body.empty() || body.size() > kMaxFrameBytes) return refused(Refusal::FrameLength);
    const Result<CborValue> parsed = codec::decodeCbor(body);
    if (!parsed.ok()) return refused(Refusal::Decode);
    const CborValue& map = parsed.value();
    if (!map.isMap()) return refused(Refusal::Field);
    const CborValue* type = map.find("type");
    if (type == nullptr || !type->isText()) return refused(Refusal::Field);
    const std::string_view name = type->asText();
    Parsed result = Refusal::UnknownType;
    if (name == "hello") result = parseHello(map);
    else if (name == "sync") result = parseSync(map);
    else if (name == "message") result = parseMessage(map);
    else if (name == "ack") result = parseAck(map);
    else if (name == "presence") result = parsePresence(map);
    else if (name == "typing") result = parseTyping(map);
    else if (name == "bye") result = parseBye(map);
    if (const Refusal* refusal = std::get_if<Refusal>(&result)) return refused(*refusal);
    Frame& frame = std::get<Frame>(result);
    const std::optional<Refusal> problem = std::visit(Check{}, frame);
    if (problem.has_value()) return refused(*problem);
    return std::move(frame);
}

std::vector<uint8_t> withLength(ByteView body) {
    std::vector<uint8_t> out;
    out.reserve(body.size() + 2);
    out.push_back(static_cast<uint8_t>(body.size() >> 8));
    out.push_back(static_cast<uint8_t>(body.size() & 0xff));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Status FrameReader::feed(ByteView data) {
    if (failed_) return refused(Refusal::FrameLength);
    if (offset_ > 0 && offset_ == buffer_.size()) {
        buffer_.clear();
        offset_ = 0;
        scanned_ = 0;
    } else if (offset_ > 65536) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset_));
        scanned_ -= offset_;
        offset_ = 0;
    }
    buffer_.insert(buffer_.end(), data.begin(), data.end());
    while (buffer_.size() - scanned_ >= 2) {
        const size_t length = (static_cast<size_t>(buffer_[scanned_]) << 8) | buffer_[scanned_ + 1];
        if (length == 0 || length > kMaxFrameBytes) {
            failed_ = true;
            return refused(Refusal::FrameLength);
        }
        if (buffer_.size() - scanned_ < 2 + length) break;
        scanned_ += 2 + length;
    }
    return Status{};
}

std::optional<std::vector<uint8_t>> FrameReader::next() {
    if (failed_ || offset_ >= scanned_) return std::nullopt;
    const size_t length = (static_cast<size_t>(buffer_[offset_]) << 8) | buffer_[offset_ + 1];
    std::vector<uint8_t> body(buffer_.begin() + static_cast<std::ptrdiff_t>(offset_ + 2),
                              buffer_.begin() + static_cast<std::ptrdiff_t>(offset_ + 2 + length));
    offset_ += 2 + length;
    return body;
}

bool isUserId(std::string_view user_id) noexcept {
    return user_id.size() == 34 && user_id.substr(0, 2) == "u_" && std::all_of(user_id.begin() + 2, user_id.end(), isLowerHex);
}

Result<ConversationId> selfConversationId(std::string_view user_id) {
    if (!isUserId(user_id)) return makeError(ErrorCode::InvalidArgument, "user_id must be u_ followed by 32 lowercase hex digits");
    std::vector<uint8_t> input;
    const std::string_view label = "apchat-self/1";
    input.insert(input.end(), label.begin(), label.end());
    input.push_back(0);
    input.insert(input.end(), user_id.begin(), user_id.end());
    const Result<crypto::Sha256Digest> digest = crypto::sha256(input);
    if (!digest.ok()) return digest.error();
    ConversationId id{};
    std::copy_n(digest.value().begin(), id.size(), id.begin());
    return id;
}

bool isFingerprintHex(std::string_view text) noexcept { return text.size() == 64 && std::all_of(text.begin(), text.end(), isLowerHex); }

Result<ConversationId> contactConversationId(const secure::Fingerprint& a, const secure::Fingerprint& b) {
    if (a == b) return makeError(ErrorCode::InvalidArgument, "a contact conversation needs two different accounts");
    const secure::Fingerprint& low = a < b ? a : b;
    const secure::Fingerprint& high = a < b ? b : a;
    std::vector<uint8_t> input;
    const std::string_view label = "apchat-contact/2";
    input.insert(input.end(), label.begin(), label.end());
    input.push_back(0);
    input.insert(input.end(), low.begin(), low.end());
    input.insert(input.end(), high.begin(), high.end());
    const Result<crypto::Sha256Digest> digest = crypto::sha256(input);
    if (!digest.ok()) return digest.error();
    ConversationId id{};
    std::copy_n(digest.value().begin(), id.size(), id.begin());
    return id;
}

Result<ConversationId> contactConversationId(std::string_view a, std::string_view b) {
    if (!isFingerprintHex(a) || !isFingerprintHex(b)) return makeError(ErrorCode::InvalidArgument, "a fingerprint must be 64 lowercase hex digits");
    secure::Fingerprint first{}, second{};
    const Result<std::vector<uint8_t>> x = codec::fromHex(a);
    const Result<std::vector<uint8_t>> y = codec::fromHex(b);
    if (!x.ok() || !y.ok()) return makeError(ErrorCode::InvalidArgument, "a fingerprint must be 64 lowercase hex digits");
    std::copy(x.value().begin(), x.value().end(), first.begin());
    std::copy(y.value().begin(), y.value().end(), second.begin());
    return contactConversationId(first, second);
}

bool isAllowedText(std::string_view utf8, bool note) noexcept {
    for (const char c : utf8) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte == 0x7f) return false;
        if (byte < 0x20) {
            if (note) return false;
            if (byte != '\t' && byte != '\n') return false;
        }
    }
    return true;
}

std::string normalizeNewlines(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r') {
            out.push_back('\n');
            if (i + 1 < text.size() && text[i + 1] == '\n') ++i;
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

}  // namespace apchat
