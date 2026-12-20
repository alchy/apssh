// @component apchat_protocol_v2
// @purpose   Deterministicky CBOR kodek ramcu v2, extrakce suroveho CBOR vyrezu payload bez re-serializace, podpisy obalky a QoS.
// @depends   core, crypto, ap_codec
// @thread    any
#include <apchat/v2/frames.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>

#include <algorithm>
#include <cstring>

namespace apchat::v2 {
namespace {

using codec::CborValue;

constexpr const char* kKindNames[]       = {"self", "contact", "group"};
constexpr const char* kPresenceNames[]   = {"available", "away", "busy", "sleep", "unavailable"};
constexpr const char* kByeNames[]        = {"idle", "shutdown", "disabled", "duplicate", "invalid", "version_incompatible", "limit", "timeout", "storage"};
constexpr const char* kBlobCancelNames[] = {"user", "not_found", "limit", "corrupt", "timeout"};
constexpr const char* kCallRejectNames[] = {"busy", "declined", "unsupported", "timeout"};
constexpr const char* kCallHangupNames[] = {"normal", "error", "network", "timeout"};
constexpr const char* kCandKindNames[]   = {"host", "srflx", "relay"};

template <typename Enum, size_t N>
std::optional<Enum> parseEnumName(const char* const (&names)[N], std::string_view name) noexcept {
    for (size_t i = 0; i < N; ++i) {
        if (name == names[i]) return static_cast<Enum>(i);
    }
    return std::nullopt;
}

template <size_t N>
CborValue toCborBytes(const std::array<uint8_t, N>& arr) {
    return CborValue::bytes(arr);
}

template <size_t N>
bool readFixedBytes(const CborValue* val, std::array<uint8_t, N>& out) {
    if (val == nullptr || !val->isBytesOfSize(N)) return false;
    std::memcpy(out.data(), val->asBytes().data(), N);
    return true;
}

bool readUintRange(const CborValue* val, uint64_t min_v, uint64_t max_v, uint64_t& out) {
    if (val == nullptr || !val->isUnsigned()) return false;
    out = val->asUnsigned();
    return out >= min_v && out <= max_v;
}

bool readString(const CborValue* val, std::string& out) {
    if (val == nullptr || !val->isText()) return false;
    out = std::string(val->asText());
    return true;
}

bool readBool(const CborValue* val, bool& out) {
    if (val == nullptr || !val->isBoolean()) return false;
    out = val->asBoolean();
    return true;
}

bool streamLess(const StreamSeqV2& a, const StreamSeqV2& b) noexcept {
    if (a.origin_device_id != b.origin_device_id) return a.origin_device_id < b.origin_device_id;
    return a.stream < b.stream;
}

bool isValidAsciiToken(std::string_view s, size_t min_len, size_t max_len) noexcept {
    if (s.size() < min_len || s.size() > max_len) return false;
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x21 || c > 0x7E) return false;
    }
    return true;
}

void appendBe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void appendBe64(std::vector<uint8_t>& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((v >> shift) & 0xFF));
    }
}

// Bounds-checked CBOR scanner: preskoci presne jednu deterministickou CBOR polozku.
// Vola se az po uspesnem codec::decodeCbor(), takze struktura je overena.
bool readCborHead(ByteView data, size_t& pos, uint8_t& major, uint64_t& arg) noexcept {
    if (pos >= data.size()) return false;
    const uint8_t initial = data[pos++];
    major = initial >> 5;
    const uint8_t info = initial & 0x1F;
    if (info < 24) {
        arg = info;
        return true;
    }
    size_t extra = 0;
    if (info == 24) extra = 1;
    else if (info == 25) extra = 2;
    else if (info == 26) extra = 4;
    else if (info == 27) extra = 8;
    else return false;
    if (data.size() - pos < extra) return false;
    arg = 0;
    for (size_t i = 0; i < extra; ++i) {
        arg = (arg << 8) | data[pos++];
    }
    return true;
}

bool skipCborItem(ByteView data, size_t& pos, int depth) noexcept {
    if (depth > codec::kCborMaxDepth) return false;
    uint8_t major = 0;
    uint64_t arg = 0;
    if (!readCborHead(data, pos, major, arg)) return false;
    switch (major) {
        case 0:   // unsigned
        case 7:   // boolean
            return true;
        case 2:   // bstr
        case 3:   // tstr
            if (arg > data.size() - pos) return false;
            pos += static_cast<size_t>(arg);
            return true;
        case 4:   // array
            for (uint64_t i = 0; i < arg; ++i) {
                if (!skipCborItem(data, pos, depth + 1)) return false;
            }
            return true;
        case 5:   // map
            for (uint64_t i = 0; i < arg; ++i) {
                if (!skipCborItem(data, pos, depth + 1)) return false;
                if (!skipCborItem(data, pos, depth + 1)) return false;
            }
            return true;
        default:
            return false;
    }
}

// Extrahuje surovy CBOR vyrez hodnoty daneho textoveho klice v korenove mape (bez re-serializace).
std::optional<ByteView> extractTopLevelMapValueSlice(ByteView body, std::string_view target_key) noexcept {
    size_t pos = 0;
    uint8_t major = 0;
    uint64_t pairs = 0;
    if (!readCborHead(body, pos, major, pairs) || major != 5) return std::nullopt;
    for (uint64_t i = 0; i < pairs; ++i) {
        uint8_t key_major = 0;
        uint64_t key_len = 0;
        if (!readCborHead(body, pos, key_major, key_len) || key_major != 3) return std::nullopt;
        if (key_len > body.size() - pos) return std::nullopt;
        const std::string_view key(reinterpret_cast<const char*>(body.data() + pos), static_cast<size_t>(key_len));
        pos += static_cast<size_t>(key_len);
        const size_t val_start = pos;
        if (!skipCborItem(body, pos, 1)) return std::nullopt;
        if (key == target_key) {
            return body.subspan(val_start, pos - val_start);
        }
    }
    return std::nullopt;
}

int cborDepth(const CborValue& v) noexcept {
    if (!v.isArray() && !v.isMap()) return 0;
    int max_child = 0;
    for (size_t i = 0; i < v.size(); ++i) {
        const int d = cborDepth(v.at(i));
        if (d > max_child) max_child = d;
    }
    return 1 + max_child;
}

// Validace poli vsech ramcu (spolecna pro koder i dekoder).
Status validateFrame(const FrameV2& frame) {
    return std::visit(
        [](const auto& f) -> Status {
            using T = std::decay_t<decltype(f)>;
            if constexpr (std::is_same_v<T, HelloFrameV2>) {
                if (f.protocol_versions.empty() || f.protocol_versions.size() > kMaxVersionsV2) {
                    return makeError(ErrorCode::InvalidArgument, "hello: invalid protocol_versions count");
                }
                uint16_t prev = 0;
                for (const uint16_t v : f.protocol_versions) {
                    if (v == 0 || v <= prev) return makeError(ErrorCode::InvalidArgument, "hello: versions not strictly ascending");
                    prev = v;
                }
                if (f.capabilities.size() > kMaxCapabilitiesV2) {
                    return makeError(ErrorCode::InvalidArgument, "hello: too many capabilities");
                }
                for (size_t i = 0; i < f.capabilities.size(); ++i) {
                    if (!isValidAsciiToken(f.capabilities[i], 1, kMaxCapabilityNameBytes)) {
                        return makeError(ErrorCode::InvalidArgument, "hello: invalid capability name");
                    }
                    if (i > 0 && f.capabilities[i - 1] >= f.capabilities[i]) {
                        return makeError(ErrorCode::InvalidArgument, "hello: capabilities not strictly sorted/unique");
                    }
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, SyncFrameV2>) {
                if (f.have.size() > kMaxHaveEntriesV2) {
                    return makeError(ErrorCode::InvalidArgument, "sync: too many have entries");
                }
                for (size_t i = 0; i < f.have.size(); ++i) {
                    if (f.have[i].seq < 1 || f.have[i].seq > kMaxSeqV2) {
                        return makeError(ErrorCode::InvalidArgument, "sync: invalid seq");
                    }
                    if (i > 0 && !streamLess(f.have[i - 1], f.have[i])) {
                        return makeError(ErrorCode::InvalidArgument, "sync: have not strictly ordered");
                    }
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, MessageFrameV2>) {
                if (f.seq < 1 || f.seq > kMaxSeqV2 || f.sent_at_ms > kMaxTimeMsV2 || f.roster_ver > kMaxSeqV2) {
                    return makeError(ErrorCode::InvalidArgument, "message: invalid envelope counters");
                }
                if (!isValidAsciiToken(f.kind, 1, kMaxKindBytesV2)) {
                    return makeError(ErrorCode::InvalidArgument, "message: invalid kind");
                }
                if (f.payload_cbor.empty() || f.payload_cbor.size() > kMaxFrameBytesV2) {
                    return makeError(ErrorCode::InvalidArgument, "message: invalid payload size");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, AckFrameV2>) {
                if (f.received < 1 || f.received > kMaxSeqV2 || f.have > kMaxSeqV2) {
                    return makeError(ErrorCode::InvalidArgument, "ack: invalid seq");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, ByeFrameV2>) {
                return okStatus();
            } else if constexpr (std::is_same_v<T, BlobRequestFrameV2>) {
                if (f.offset > kMaxBlobSizeBytes || f.max_bytes < 1 || f.max_bytes > kMaxBlobChunkBytes) {
                    return makeError(ErrorCode::InvalidArgument, "blob_request: invalid range");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, BlobChunkFrameV2>) {
                if (f.offset > kMaxBlobSizeBytes || f.data.size() > kMaxBlobChunkBytes) {
                    return makeError(ErrorCode::InvalidArgument, "blob_chunk: invalid range");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, BlobCancelFrameV2>) {
                return okStatus();
            } else if constexpr (std::is_same_v<T, PresenceFrameV2>) {
                if (f.note.size() > kMaxNoteBytesV2 || f.changed_at > kMaxTimeSecondsV2) {
                    return makeError(ErrorCode::InvalidArgument, "presence: invalid field");
                }
                if (!codec::isValidUtf8(f.note) || !isAllowedTextV2(f.note, true)) {
                    return makeError(ErrorCode::InvalidArgument, "presence: invalid note text");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, TypingFrameV2>) {
                return okStatus();
            } else if constexpr (std::is_same_v<T, ReadFrameV2>) {
                if (f.seq < 1 || f.seq > kMaxSeqV2 || f.read_at_ms > kMaxTimeMsV2) {
                    return makeError(ErrorCode::InvalidArgument, "read: invalid field");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, CallInviteFrameV2>) {
                if (f.codecs.empty() || f.codecs.size() > kMaxCallCodecs) {
                    return makeError(ErrorCode::InvalidArgument, "call_invite: invalid codecs count");
                }
                for (const auto& c : f.codecs) {
                    if (!isValidAsciiToken(c, 1, kMaxCallCodecBytes)) {
                        return makeError(ErrorCode::InvalidArgument, "call_invite: invalid codec");
                    }
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, CallAnswerFrameV2>) {
                if (!isValidAsciiToken(f.codec, 1, kMaxCallCodecBytes)) {
                    return makeError(ErrorCode::InvalidArgument, "call_answer: invalid codec");
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, CallRejectFrameV2> || std::is_same_v<T, CallHangupFrameV2>) {
                return okStatus();
            } else if constexpr (std::is_same_v<T, CallCandidatesFrameV2>) {
                if (f.candidates.size() > kMaxCallCandidates) {
                    return makeError(ErrorCode::InvalidArgument, "call_candidates: too many candidates");
                }
                for (const auto& c : f.candidates) {
                    if (!isValidAsciiToken(c.addr, 1, kMaxCandidateAddrBytes) || c.port == 0) {
                        return makeError(ErrorCode::InvalidArgument, "call_candidates: invalid candidate");
                    }
                }
                return okStatus();
            } else if constexpr (std::is_same_v<T, CallStatsFrameV2>) {
                if (f.rtt_ms > 60000 || f.loss_permille > 1000 || f.bitrate_kbps > 100000) {
                    return makeError(ErrorCode::InvalidArgument, "call_stats: out of range");
                }
                return okStatus();
            }
        },
        frame);
}

}  // namespace

const char* conversationKindV2Name(ConversationKindV2 kind) noexcept { return kKindNames[static_cast<size_t>(kind)]; }
const char* presenceStateV2Name(PresenceStateV2 state) noexcept { return kPresenceNames[static_cast<size_t>(state)]; }
const char* byeReasonV2Name(ByeReasonV2 reason) noexcept { return kByeNames[static_cast<size_t>(reason)]; }
const char* blobCancelReasonV2Name(BlobCancelReasonV2 reason) noexcept { return kBlobCancelNames[static_cast<size_t>(reason)]; }
const char* callRejectReasonV2Name(CallRejectReasonV2 reason) noexcept { return kCallRejectNames[static_cast<size_t>(reason)]; }
const char* callHangupReasonV2Name(CallHangupReasonV2 reason) noexcept { return kCallHangupNames[static_cast<size_t>(reason)]; }
const char* candidateKindV2Name(CandidateKindV2 kind) noexcept { return kCandKindNames[static_cast<size_t>(kind)]; }

std::optional<ConversationKindV2> parseConversationKindV2(std::string_view name) noexcept { return parseEnumName<ConversationKindV2>(kKindNames, name); }
std::optional<PresenceStateV2>    parsePresenceStateV2(std::string_view name) noexcept { return parseEnumName<PresenceStateV2>(kPresenceNames, name); }
std::optional<ByeReasonV2>        parseByeReasonV2(std::string_view name) noexcept { return parseEnumName<ByeReasonV2>(kByeNames, name); }
std::optional<BlobCancelReasonV2> parseBlobCancelReasonV2(std::string_view name) noexcept { return parseEnumName<BlobCancelReasonV2>(kBlobCancelNames, name); }
std::optional<CallRejectReasonV2> parseCallRejectReasonV2(std::string_view name) noexcept { return parseEnumName<CallRejectReasonV2>(kCallRejectNames, name); }
std::optional<CallHangupReasonV2> parseCallHangupReasonV2(std::string_view name) noexcept { return parseEnumName<CallHangupReasonV2>(kCallHangupNames, name); }
std::optional<CandidateKindV2>    parseCandidateKindV2(std::string_view name) noexcept { return parseEnumName<CandidateKindV2>(kCandKindNames, name); }

const char* frameTypeNameV2(const FrameV2& frame) noexcept {
    return std::visit(
        [](const auto& f) -> const char* {
            using T = std::decay_t<decltype(f)>;
            if constexpr (std::is_same_v<T, HelloFrameV2>) return "hello";
            else if constexpr (std::is_same_v<T, SyncFrameV2>) return "sync";
            else if constexpr (std::is_same_v<T, MessageFrameV2>) return "message";
            else if constexpr (std::is_same_v<T, AckFrameV2>) return "ack";
            else if constexpr (std::is_same_v<T, ByeFrameV2>) return "bye";
            else if constexpr (std::is_same_v<T, BlobRequestFrameV2>) return "blob_request";
            else if constexpr (std::is_same_v<T, BlobChunkFrameV2>) return "blob_chunk";
            else if constexpr (std::is_same_v<T, BlobCancelFrameV2>) return "blob_cancel";
            else if constexpr (std::is_same_v<T, PresenceFrameV2>) return "presence";
            else if constexpr (std::is_same_v<T, TypingFrameV2>) return "typing";
            else if constexpr (std::is_same_v<T, ReadFrameV2>) return "read";
            else if constexpr (std::is_same_v<T, CallInviteFrameV2>) return "call_invite";
            else if constexpr (std::is_same_v<T, CallAnswerFrameV2>) return "call_answer";
            else if constexpr (std::is_same_v<T, CallRejectFrameV2>) return "call_reject";
            else if constexpr (std::is_same_v<T, CallHangupFrameV2>) return "call_hangup";
            else if constexpr (std::is_same_v<T, CallCandidatesFrameV2>) return "call_candidates";
            else if constexpr (std::is_same_v<T, CallStatsFrameV2>) return "call_stats";
        },
        frame);
}

QosPriority framePriority(const FrameV2& frame, bool blob_is_big) noexcept {
    return std::visit(
        [blob_is_big](const auto& f) -> QosPriority {
            using T = std::decay_t<decltype(f)>;
            if constexpr (std::is_same_v<T, ByeFrameV2> || std::is_same_v<T, HelloFrameV2> ||
                          std::is_same_v<T, CallInviteFrameV2> || std::is_same_v<T, CallAnswerFrameV2> ||
                          std::is_same_v<T, CallRejectFrameV2> || std::is_same_v<T, CallHangupFrameV2> ||
                          std::is_same_v<T, CallCandidatesFrameV2> || std::is_same_v<T, CallStatsFrameV2>) {
                return QosPriority::P0;
            } else if constexpr (std::is_same_v<T, AckFrameV2> || std::is_same_v<T, SyncFrameV2> ||
                                 std::is_same_v<T, MessageFrameV2>) {
                return QosPriority::P1;
            } else if constexpr (std::is_same_v<T, PresenceFrameV2> || std::is_same_v<T, TypingFrameV2> ||
                                 std::is_same_v<T, ReadFrameV2>) {
                return QosPriority::P2;
            } else {
                return blob_is_big ? QosPriority::P4 : QosPriority::P3;
            }
        },
        frame);
}

Result<std::vector<uint8_t>> encodeFrameV2(const FrameV2& frame) {
    if (const Status st = validateFrame(frame); !st.ok()) return st;

    Result<CborValue> map_res = std::visit(
        [](const auto& f) -> Result<CborValue> {
            using T = std::decay_t<decltype(f)>;
            CborValue m = CborValue::map();
            if constexpr (std::is_same_v<T, HelloFrameV2>) {
                CborValue vers = CborValue::array();
                for (const uint16_t v : f.protocol_versions) vers.append(CborValue::unsignedInteger(v));
                CborValue caps = CborValue::array();
                for (const auto& c : f.capabilities) caps.append(CborValue::text(c));
                m.set("type", CborValue::text("hello"));
                m.set("protocol_versions", std::move(vers));
                m.set("device_id", toCborBytes(f.device_id));
                m.set("capabilities", std::move(caps));
            } else if constexpr (std::is_same_v<T, SyncFrameV2>) {
                CborValue have = CborValue::array();
                for (const auto& item : f.have) {
                    CborValue entry = CborValue::map();
                    entry.set("origin_device_id", toCborBytes(item.origin_device_id));
                    entry.set("stream", toCborBytes(item.stream));
                    entry.set("seq", CborValue::unsignedInteger(item.seq));
                    have.append(std::move(entry));
                }
                m.set("type", CborValue::text("sync"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("kind", CborValue::text(conversationKindV2Name(f.kind)));
                m.set("have", std::move(have));
                m.set("more", CborValue::boolean(f.more));
            } else if constexpr (std::is_same_v<T, MessageFrameV2>) {
                auto payload_val = codec::decodeCbor(f.payload_cbor);
                if (!payload_val.ok() || !payload_val.value().isMap()) {
                    return makeError(ErrorCode::InvalidArgument, "message: payload_cbor must be deterministic CBOR map");
                }
                if (cborDepth(payload_val.value()) > codec::kCborMaxDepth - 1) {
                    return makeError(ErrorCode::InvalidArgument, "message: payload CBOR depth exceeds limit");
                }
                m.set("type", CborValue::text("message"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("origin_device_id", toCborBytes(f.origin_device_id));
                m.set("stream", toCborBytes(f.stream));
                m.set("seq", CborValue::unsignedInteger(f.seq));
                m.set("sent_at_ms", CborValue::unsignedInteger(f.sent_at_ms));
                m.set("kind", CborValue::text(f.kind));
                m.set("roster_ver", CborValue::unsignedInteger(f.roster_ver));
                m.set("payload", std::move(payload_val.value()));
                m.set("sig", toCborBytes(f.sig));
            } else if constexpr (std::is_same_v<T, AckFrameV2>) {
                m.set("type", CborValue::text("ack"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("origin_device_id", toCborBytes(f.origin_device_id));
                m.set("stream", toCborBytes(f.stream));
                m.set("received", CborValue::unsignedInteger(f.received));
                m.set("have", CborValue::unsignedInteger(f.have));
            } else if constexpr (std::is_same_v<T, ByeFrameV2>) {
                m.set("type", CborValue::text("bye"));
                m.set("reason", CborValue::text(byeReasonV2Name(f.reason)));
            } else if constexpr (std::is_same_v<T, BlobRequestFrameV2>) {
                m.set("type", CborValue::text("blob_request"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("blob_id", toCborBytes(f.blob_id));
                m.set("offset", CborValue::unsignedInteger(f.offset));
                m.set("max_bytes", CborValue::unsignedInteger(f.max_bytes));
            } else if constexpr (std::is_same_v<T, BlobChunkFrameV2>) {
                m.set("type", CborValue::text("blob_chunk"));
                m.set("blob_id", toCborBytes(f.blob_id));
                m.set("offset", CborValue::unsignedInteger(f.offset));
                m.set("data", CborValue::bytes(f.data));
                m.set("eof", CborValue::boolean(f.eof));
            } else if constexpr (std::is_same_v<T, BlobCancelFrameV2>) {
                m.set("type", CborValue::text("blob_cancel"));
                m.set("blob_id", toCborBytes(f.blob_id));
                m.set("reason", CborValue::text(blobCancelReasonV2Name(f.reason)));
            } else if constexpr (std::is_same_v<T, PresenceFrameV2>) {
                m.set("type", CborValue::text("presence"));
                m.set("state", CborValue::text(presenceStateV2Name(f.state)));
                m.set("note", CborValue::text(f.note));
                m.set("changed_at", CborValue::unsignedInteger(f.changed_at));
            } else if constexpr (std::is_same_v<T, TypingFrameV2>) {
                m.set("type", CborValue::text("typing"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("active", CborValue::boolean(f.active));
            } else if constexpr (std::is_same_v<T, ReadFrameV2>) {
                m.set("type", CborValue::text("read"));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("origin_device_id", toCborBytes(f.origin_device_id));
                m.set("stream", toCborBytes(f.stream));
                m.set("seq", CborValue::unsignedInteger(f.seq));
                m.set("read_at_ms", CborValue::unsignedInteger(f.read_at_ms));
            } else if constexpr (std::is_same_v<T, CallInviteFrameV2>) {
                CborValue codecs = CborValue::array();
                for (const auto& c : f.codecs) codecs.append(CborValue::text(c));
                m.set("type", CborValue::text("call_invite"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("conversation_id", toCborBytes(f.conversation_id));
                m.set("video", CborValue::boolean(f.video));
                m.set("codecs", std::move(codecs));
            } else if constexpr (std::is_same_v<T, CallAnswerFrameV2>) {
                m.set("type", CborValue::text("call_answer"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("video", CborValue::boolean(f.video));
                m.set("codec", CborValue::text(f.codec));
            } else if constexpr (std::is_same_v<T, CallRejectFrameV2>) {
                m.set("type", CborValue::text("call_reject"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("reason", CborValue::text(callRejectReasonV2Name(f.reason)));
            } else if constexpr (std::is_same_v<T, CallHangupFrameV2>) {
                m.set("type", CborValue::text("call_hangup"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("reason", CborValue::text(callHangupReasonV2Name(f.reason)));
            } else if constexpr (std::is_same_v<T, CallCandidatesFrameV2>) {
                CborValue arr = CborValue::array();
                for (const auto& c : f.candidates) {
                    CborValue item = CborValue::map();
                    item.set("addr", CborValue::text(c.addr));
                    item.set("port", CborValue::unsignedInteger(c.port));
                    item.set("kind", CborValue::text(candidateKindV2Name(c.kind)));
                    arr.append(std::move(item));
                }
                m.set("type", CborValue::text("call_candidates"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("candidates", std::move(arr));
            } else if constexpr (std::is_same_v<T, CallStatsFrameV2>) {
                m.set("type", CborValue::text("call_stats"));
                m.set("call_id", toCborBytes(f.call_id));
                m.set("rtt_ms", CborValue::unsignedInteger(f.rtt_ms));
                m.set("loss_permille", CborValue::unsignedInteger(f.loss_permille));
                m.set("bitrate_kbps", CborValue::unsignedInteger(f.bitrate_kbps));
                m.set("video_active", CborValue::boolean(f.video_active));
            }
            return m;
        },
        frame);

    if (!map_res.ok()) return map_res.error();
    std::vector<uint8_t> encoded = codec::encodeCbor(map_res.value());
    if (encoded.empty() || encoded.size() > kMaxFrameBytesV2) {
        return makeError(ErrorCode::InvalidArgument, "frame_length");
    }
    return encoded;
}

Result<FrameV2> decodeFrameV2(ByteView body) {
    if (body.empty() || body.size() > kMaxFrameBytesV2) {
        return makeError(ErrorCode::Format, "frame_length");
    }
    auto root_res = codec::decodeCbor(body);
    if (!root_res.ok()) return makeError(ErrorCode::Format, "decode");
    const CborValue& root = root_res.value();
    if (!root.isMap()) return makeError(ErrorCode::Format, "decode");

    const CborValue* type_val = root.find("type");
    if (type_val == nullptr || !type_val->isText()) return makeError(ErrorCode::Format, "unknown_type");
    const std::string_view type = type_val->asText();

    FrameV2 out;
    if (type == "hello") {
        if (!root.hasExactKeys({"type", "protocol_versions", "device_id", "capabilities"})) {
            return makeError(ErrorCode::Format, "field");
        }
        HelloFrameV2 f;
        f.protocol_versions.clear();
        const CborValue* vers = root.find("protocol_versions");
        const CborValue* caps = root.find("capabilities");
        if (!vers || !vers->isArray() || !caps || !caps->isArray() || !readFixedBytes(root.find("device_id"), f.device_id)) {
            return makeError(ErrorCode::Format, "field");
        }
        for (size_t i = 0; i < vers->size(); ++i) {
            uint64_t v = 0;
            if (!readUintRange(&vers->at(i), 1, 65535, v)) return makeError(ErrorCode::Format, "field");
            f.protocol_versions.push_back(static_cast<uint16_t>(v));
        }
        for (size_t i = 0; i < caps->size(); ++i) {
            std::string c;
            if (!readString(&caps->at(i), c)) return makeError(ErrorCode::Format, "field");
            f.capabilities.push_back(std::move(c));
        }
        out = std::move(f);
    } else if (type == "sync") {
        if (!root.hasExactKeys({"type", "conversation_id", "kind", "have", "more"})) {
            return makeError(ErrorCode::Format, "field");
        }
        SyncFrameV2 f;
        std::string kind_str;
        const CborValue* have = root.find("have");
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readString(root.find("kind"), kind_str) || !have || !have->isArray() ||
            !readBool(root.find("more"), f.more)) {
            return makeError(ErrorCode::Format, "field");
        }
        const auto kind = parseConversationKindV2(kind_str);
        if (!kind) return makeError(ErrorCode::Format, "field");
        f.kind = *kind;
        for (size_t i = 0; i < have->size(); ++i) {
            const CborValue& item = have->at(i);
            if (!item.isMap() || !item.hasExactKeys({"origin_device_id", "stream", "seq"})) {
                return makeError(ErrorCode::Format, "field");
            }
            StreamSeqV2 entry;
            if (!readFixedBytes(item.find("origin_device_id"), entry.origin_device_id) ||
                !readFixedBytes(item.find("stream"), entry.stream) ||
                !readUintRange(item.find("seq"), 1, kMaxSeqV2, entry.seq)) {
                return makeError(ErrorCode::Format, "field");
            }
            f.have.push_back(entry);
        }
        out = std::move(f);
    } else if (type == "message") {
        if (!root.hasExactKeys({"type", "conversation_id", "origin_device_id", "stream", "seq", "sent_at_ms",
                                "kind", "roster_ver", "payload", "sig"})) {
            return makeError(ErrorCode::Format, "field");
        }
        const CborValue* payload_val = root.find("payload");
        if (payload_val == nullptr || !payload_val->isMap()) return makeError(ErrorCode::Format, "field");
        const auto raw_payload = extractTopLevelMapValueSlice(body, "payload");
        if (!raw_payload) return makeError(ErrorCode::Format, "decode");

        MessageFrameV2 f;
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readFixedBytes(root.find("origin_device_id"), f.origin_device_id) ||
            !readFixedBytes(root.find("stream"), f.stream) ||
            !readUintRange(root.find("seq"), 1, kMaxSeqV2, f.seq) ||
            !readUintRange(root.find("sent_at_ms"), 0, kMaxTimeMsV2, f.sent_at_ms) ||
            !readString(root.find("kind"), f.kind) ||
            !readUintRange(root.find("roster_ver"), 0, kMaxSeqV2, f.roster_ver) ||
            !readFixedBytes(root.find("sig"), f.sig)) {
            return makeError(ErrorCode::Format, "field");
        }
        f.payload_cbor.assign(raw_payload->begin(), raw_payload->end());
        out = std::move(f);
    } else if (type == "ack") {
        if (!root.hasExactKeys({"type", "conversation_id", "origin_device_id", "stream", "received", "have"})) {
            return makeError(ErrorCode::Format, "field");
        }
        AckFrameV2 f;
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readFixedBytes(root.find("origin_device_id"), f.origin_device_id) ||
            !readFixedBytes(root.find("stream"), f.stream) ||
            !readUintRange(root.find("received"), 1, kMaxSeqV2, f.received) ||
            !readUintRange(root.find("have"), 0, kMaxSeqV2, f.have)) {
            return makeError(ErrorCode::Format, "field");
        }
        out = std::move(f);
    } else if (type == "bye") {
        if (!root.hasExactKeys({"type", "reason"})) return makeError(ErrorCode::Format, "field");
        std::string reason_str;
        if (!readString(root.find("reason"), reason_str)) return makeError(ErrorCode::Format, "field");
        const auto reason = parseByeReasonV2(reason_str);
        if (!reason) return makeError(ErrorCode::Format, "field");
        out = ByeFrameV2{*reason};
    } else if (type == "blob_request") {
        if (!root.hasExactKeys({"type", "conversation_id", "blob_id", "offset", "max_bytes"})) {
            return makeError(ErrorCode::Format, "field");
        }
        BlobRequestFrameV2 f;
        uint64_t max_b = 0;
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readFixedBytes(root.find("blob_id"), f.blob_id) ||
            !readUintRange(root.find("offset"), 0, kMaxBlobSizeBytes, f.offset) ||
            !readUintRange(root.find("max_bytes"), 1, kMaxBlobChunkBytes, max_b)) {
            return makeError(ErrorCode::Format, "field");
        }
        f.max_bytes = static_cast<uint32_t>(max_b);
        out = std::move(f);
    } else if (type == "blob_chunk") {
        if (!root.hasExactKeys({"type", "blob_id", "offset", "data", "eof"})) {
            return makeError(ErrorCode::Format, "field");
        }
        BlobChunkFrameV2 f;
        const CborValue* data_val = root.find("data");
        if (!readFixedBytes(root.find("blob_id"), f.blob_id) ||
            !readUintRange(root.find("offset"), 0, kMaxBlobSizeBytes, f.offset) ||
            !data_val || !data_val->isBytes() || !readBool(root.find("eof"), f.eof)) {
            return makeError(ErrorCode::Format, "field");
        }
        f.data = data_val->asBytes();
        out = std::move(f);
    } else if (type == "blob_cancel") {
        if (!root.hasExactKeys({"type", "blob_id", "reason"})) return makeError(ErrorCode::Format, "field");
        BlobCancelFrameV2 f;
        std::string reason_str;
        if (!readFixedBytes(root.find("blob_id"), f.blob_id) || !readString(root.find("reason"), reason_str)) {
            return makeError(ErrorCode::Format, "field");
        }
        const auto reason = parseBlobCancelReasonV2(reason_str);
        if (!reason) return makeError(ErrorCode::Format, "field");
        f.reason = *reason;
        out = std::move(f);
    } else if (type == "presence") {
        if (!root.hasExactKeys({"type", "state", "note", "changed_at"})) return makeError(ErrorCode::Format, "field");
        PresenceFrameV2 f;
        std::string state_str;
        if (!readString(root.find("state"), state_str) || !readString(root.find("note"), f.note) ||
            !readUintRange(root.find("changed_at"), 0, kMaxTimeSecondsV2, f.changed_at)) {
            return makeError(ErrorCode::Format, "field");
        }
        const auto state = parsePresenceStateV2(state_str);
        if (!state) return makeError(ErrorCode::Format, "field");
        f.state = *state;
        out = std::move(f);
    } else if (type == "typing") {
        if (!root.hasExactKeys({"type", "conversation_id", "active"})) return makeError(ErrorCode::Format, "field");
        TypingFrameV2 f;
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readBool(root.find("active"), f.active)) {
            return makeError(ErrorCode::Format, "field");
        }
        out = std::move(f);
    } else if (type == "read") {
        if (!root.hasExactKeys({"type", "conversation_id", "origin_device_id", "stream", "seq", "read_at_ms"})) {
            return makeError(ErrorCode::Format, "field");
        }
        ReadFrameV2 f;
        if (!readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readFixedBytes(root.find("origin_device_id"), f.origin_device_id) ||
            !readFixedBytes(root.find("stream"), f.stream) ||
            !readUintRange(root.find("seq"), 1, kMaxSeqV2, f.seq) ||
            !readUintRange(root.find("read_at_ms"), 0, kMaxTimeMsV2, f.read_at_ms)) {
            return makeError(ErrorCode::Format, "field");
        }
        out = std::move(f);
    } else if (type == "call_invite") {
        if (!root.hasExactKeys({"type", "call_id", "conversation_id", "video", "codecs"})) {
            return makeError(ErrorCode::Format, "field");
        }
        CallInviteFrameV2 f;
        const CborValue* codecs = root.find("codecs");
        if (!readFixedBytes(root.find("call_id"), f.call_id) ||
            !readFixedBytes(root.find("conversation_id"), f.conversation_id) ||
            !readBool(root.find("video"), f.video) || !codecs || !codecs->isArray()) {
            return makeError(ErrorCode::Format, "field");
        }
        for (size_t i = 0; i < codecs->size(); ++i) {
            std::string c;
            if (!readString(&codecs->at(i), c)) return makeError(ErrorCode::Format, "field");
            f.codecs.push_back(std::move(c));
        }
        out = std::move(f);
    } else if (type == "call_answer") {
        if (!root.hasExactKeys({"type", "call_id", "video", "codec"})) return makeError(ErrorCode::Format, "field");
        CallAnswerFrameV2 f;
        if (!readFixedBytes(root.find("call_id"), f.call_id) ||
            !readBool(root.find("video"), f.video) || !readString(root.find("codec"), f.codec)) {
            return makeError(ErrorCode::Format, "field");
        }
        out = std::move(f);
    } else if (type == "call_reject") {
        if (!root.hasExactKeys({"type", "call_id", "reason"})) return makeError(ErrorCode::Format, "field");
        CallRejectFrameV2 f;
        std::string reason_str;
        if (!readFixedBytes(root.find("call_id"), f.call_id) || !readString(root.find("reason"), reason_str)) {
            return makeError(ErrorCode::Format, "field");
        }
        const auto reason = parseCallRejectReasonV2(reason_str);
        if (!reason) return makeError(ErrorCode::Format, "field");
        f.reason = *reason;
        out = std::move(f);
    } else if (type == "call_hangup") {
        if (!root.hasExactKeys({"type", "call_id", "reason"})) return makeError(ErrorCode::Format, "field");
        CallHangupFrameV2 f;
        std::string reason_str;
        if (!readFixedBytes(root.find("call_id"), f.call_id) || !readString(root.find("reason"), reason_str)) {
            return makeError(ErrorCode::Format, "field");
        }
        const auto reason = parseCallHangupReasonV2(reason_str);
        if (!reason) return makeError(ErrorCode::Format, "field");
        f.reason = *reason;
        out = std::move(f);
    } else if (type == "call_candidates") {
        if (!root.hasExactKeys({"type", "call_id", "candidates"})) return makeError(ErrorCode::Format, "field");
        CallCandidatesFrameV2 f;
        const CborValue* arr = root.find("candidates");
        if (!readFixedBytes(root.find("call_id"), f.call_id) || !arr || !arr->isArray()) {
            return makeError(ErrorCode::Format, "field");
        }
        for (size_t i = 0; i < arr->size(); ++i) {
            const CborValue& item = arr->at(i);
            if (!item.isMap() || !item.hasExactKeys({"addr", "port", "kind"})) {
                return makeError(ErrorCode::Format, "field");
            }
            CallCandidateV2 c;
            uint64_t port = 0;
            std::string kstr;
            if (!readString(item.find("addr"), c.addr) || !readUintRange(item.find("port"), 1, 65535, port) ||
                !readString(item.find("kind"), kstr)) {
                return makeError(ErrorCode::Format, "field");
            }
            const auto k = parseCandidateKindV2(kstr);
            if (!k) return makeError(ErrorCode::Format, "field");
            c.port = static_cast<uint16_t>(port);
            c.kind = *k;
            f.candidates.push_back(std::move(c));
        }
        out = std::move(f);
    } else if (type == "call_stats") {
        if (!root.hasExactKeys({"type", "call_id", "rtt_ms", "loss_permille", "bitrate_kbps", "video_active"})) {
            return makeError(ErrorCode::Format, "field");
        }
        CallStatsFrameV2 f;
        uint64_t rtt = 0;
        uint64_t loss = 0;
        uint64_t br = 0;
        if (!readFixedBytes(root.find("call_id"), f.call_id) ||
            !readUintRange(root.find("rtt_ms"), 0, 60000, rtt) ||
            !readUintRange(root.find("loss_permille"), 0, 1000, loss) ||
            !readUintRange(root.find("bitrate_kbps"), 0, 100000, br) ||
            !readBool(root.find("video_active"), f.video_active)) {
            return makeError(ErrorCode::Format, "field");
        }
        f.rtt_ms = static_cast<uint32_t>(rtt);
        f.loss_permille = static_cast<uint16_t>(loss);
        f.bitrate_kbps = static_cast<uint32_t>(br);
        out = std::move(f);
    } else {
        return makeError(ErrorCode::Format, "unknown_type");
    }

    if (const Status st = validateFrame(out); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return out;
}

Result<std::vector<uint8_t>> withLengthV2(ByteView body) {
    if (body.empty() || body.size() > kMaxFrameBytesV2) {
        return makeError(ErrorCode::InvalidArgument, "frame_length");
    }
    std::vector<uint8_t> out;
    out.reserve(2 + body.size());
    out.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Status FrameReaderV2::feed(ByteView data) {
    if (failed_) return makeError(ErrorCode::Format, "frame_length");
    if (offset_ > 0 && offset_ == buffer_.size()) {
        buffer_.clear();
        offset_ = 0;
        scanned_ = 0;
    } else if (offset_ > 4096) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(offset_));
        scanned_ -= offset_;
        offset_ = 0;
    }
    const size_t pending_bytes = buffer_.size() - offset_;
    if (data.size() > kMaxReaderBufferBytes || pending_bytes > kMaxReaderBufferBytes - data.size()) {
        failed_ = true;
        return makeError(ErrorCode::Format, "frame_length");
    }
    buffer_.insert(buffer_.end(), data.begin(), data.end());

    while (buffer_.size() - scanned_ >= 2) {
        const size_t len = (static_cast<size_t>(buffer_[scanned_]) << 8) | static_cast<size_t>(buffer_[scanned_ + 1]);
        if (len == 0 || len > kMaxFrameBytesV2) {
            failed_ = true;
            return makeError(ErrorCode::Format, "frame_length");
        }
        if (buffer_.size() - scanned_ < 2 + len) break;
        scanned_ += 2 + len;
    }
    return okStatus();
}

std::optional<std::vector<uint8_t>> FrameReaderV2::next() {
    if (failed_ || scanned_ <= offset_) return std::nullopt;
    const size_t len = (static_cast<size_t>(buffer_[offset_]) << 8) | static_cast<size_t>(buffer_[offset_ + 1]);
    std::vector<uint8_t> body(buffer_.begin() + static_cast<std::ptrdiff_t>(offset_ + 2),
                              buffer_.begin() + static_cast<std::ptrdiff_t>(offset_ + 2 + len));
    offset_ += 2 + len;
    if (offset_ == buffer_.size()) {
        buffer_.clear();
        offset_ = 0;
        scanned_ = 0;
    }
    return body;
}

Result<ConversationId> selfConversationIdV2(ByteView user_fp) {
    if (user_fp.size() != 32) return makeError(ErrorCode::InvalidArgument, "selfConversationIdV2: user_fp must be 32 B");
    static constexpr uint8_t kDomain[] = {'a','p','c','h','a','t','-','s','e','l','f','/','2','\0'};
    std::vector<uint8_t> input;
    input.reserve(sizeof(kDomain) + user_fp.size());
    input.insert(input.end(), std::begin(kDomain), std::end(kDomain));
    input.insert(input.end(), user_fp.begin(), user_fp.end());
    auto hash = crypto::sha256(input);
    if (!hash.ok()) return hash.error();
    ConversationId id{};
    std::memcpy(id.data(), hash.value().data(), id.size());
    return id;
}

Result<ConversationId> contactConversationIdV2(ByteView fp_a, ByteView fp_b) {
    if (fp_a.size() != 32 || fp_b.size() != 32) {
        return makeError(ErrorCode::InvalidArgument, "contactConversationIdV2: user_fp must be 32 B");
    }
    const int cmp = std::memcmp(fp_a.data(), fp_b.data(), 32);
    if (cmp == 0) return makeError(ErrorCode::InvalidArgument, "contactConversationIdV2: identical fingerprints");
    const ByteView first  = cmp < 0 ? fp_a : fp_b;
    const ByteView second = cmp < 0 ? fp_b : fp_a;

    static constexpr uint8_t kDomain[] = {'a','p','c','h','a','t','-','c','o','n','t','a','c','t','/','2','\0'};
    std::vector<uint8_t> input;
    input.reserve(sizeof(kDomain) + 64);
    input.insert(input.end(), std::begin(kDomain), std::end(kDomain));
    input.insert(input.end(), first.begin(), first.end());
    input.insert(input.end(), second.begin(), second.end());
    auto hash = crypto::sha256(input);
    if (!hash.ok()) return hash.error();
    ConversationId id{};
    std::memcpy(id.data(), hash.value().data(), id.size());
    return id;
}

Result<crypto::Sha256Digest> envelopeDigest(const MessageFrameV2& msg) {
    if (msg.kind.empty() || msg.kind.size() > kMaxKindBytesV2 || msg.payload_cbor.empty() ||
        msg.payload_cbor.size() > kMaxFrameBytesV2) {
        return makeError(ErrorCode::InvalidArgument, "envelopeDigest: invalid message fields");
    }
    static constexpr uint8_t kDomain[] = {'a','p','c','h','a','t','-','m','s','g','-','v','2','\0'};
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kDomain) + 16 + 32 + 8 + 8 + 8 + 4 + msg.kind.size() + 8 + 4 + msg.payload_cbor.size());
    buf.insert(buf.end(), std::begin(kDomain), std::end(kDomain));
    buf.insert(buf.end(), msg.conversation_id.begin(), msg.conversation_id.end());
    buf.insert(buf.end(), msg.origin_device_id.begin(), msg.origin_device_id.end());
    buf.insert(buf.end(), msg.stream.begin(), msg.stream.end());
    appendBe64(buf, msg.seq);
    appendBe64(buf, msg.sent_at_ms);
    appendBe32(buf, static_cast<uint32_t>(msg.kind.size()));
    buf.insert(buf.end(), msg.kind.begin(), msg.kind.end());
    appendBe64(buf, msg.roster_ver);
    appendBe32(buf, static_cast<uint32_t>(msg.payload_cbor.size()));
    buf.insert(buf.end(), msg.payload_cbor.begin(), msg.payload_cbor.end());
    return crypto::sha256(buf);
}

Status signEnvelope(MessageFrameV2& msg, crypto::DeviceKeys& keys) {
    auto digest = envelopeDigest(msg);
    if (!digest.ok()) return digest.error();
    auto sig = keys.sign(digest.value());
    if (!sig.ok()) return sig.error();
    msg.sig = sig.value();
    return okStatus();
}

Status verifyEnvelopeSignature(const MessageFrameV2& msg, ByteView signing_public_key) {
    auto digest = envelopeDigest(msg);
    if (!digest.ok()) return digest.error();
    return crypto::p256Verify(signing_public_key, digest.value(), msg.sig);
}

bool isAllowedTextV2(std::string_view utf8, bool note) noexcept {
    for (const char ch : utf8) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == 0x7F) return false;
        if (c < 0x20) {
            if (note || (c != '\t' && c != '\n')) return false;
        }
    }
    return true;
}

namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

constexpr uint32_t rotr32(uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

}  // namespace

Sha256Stream::Sha256Stream() noexcept {
    reset();
}

Sha256Stream::~Sha256Stream() noexcept {
    crypto::secureZero(state_.data(), sizeof(state_));
    crypto::secureZero(buffer_.data(), sizeof(buffer_));
    buffer_len_  = 0;
    total_bytes_ = 0;
}

void Sha256Stream::reset() noexcept {
    state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    crypto::secureZero(buffer_.data(), sizeof(buffer_));
    buffer_len_  = 0;
    total_bytes_ = 0;
}

void Sha256Stream::compressBlock(const uint8_t* block) noexcept {
    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];

    for (size_t i = 0; i < 64; ++i) {
        const uint32_t s1  = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const uint32_t ch  = (e & f) ^ ((~e) & g);
        const uint32_t t1  = h + s1 + ch + kSha256K[i] + w[i];
        const uint32_t s0  = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2  = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
    crypto::secureZero(w.data(), sizeof(w));
}

void Sha256Stream::update(ByteView data) noexcept {
    if (data.empty()) return;
    total_bytes_ += data.size();
    size_t pos = 0;

    if (buffer_len_ > 0) {
        const size_t take = std::min(64u - buffer_len_, data.size());
        std::memcpy(buffer_.data() + buffer_len_, data.data(), take);
        buffer_len_ += take;
        pos += take;
        if (buffer_len_ == 64) {
            compressBlock(buffer_.data());
            buffer_len_ = 0;
        }
    }

    while (pos + 64 <= data.size()) {
        compressBlock(data.data() + pos);
        pos += 64;
    }

    if (pos < data.size()) {
        buffer_len_ = data.size() - pos;
        std::memcpy(buffer_.data(), data.data() + pos, buffer_len_);
    }
}

crypto::Sha256Digest Sha256Stream::finish() noexcept {
    const uint64_t bit_len = total_bytes_ * 8ull;
    buffer_[buffer_len_++] = 0x80u;
    if (buffer_len_ > 56) {
        std::memset(buffer_.data() + buffer_len_, 0, 64 - buffer_len_);
        compressBlock(buffer_.data());
        buffer_len_ = 0;
    }
    std::memset(buffer_.data() + buffer_len_, 0, 56 - buffer_len_);
    for (int i = 0; i < 8; ++i) {
        buffer_[56 + i] = static_cast<uint8_t>((bit_len >> (56 - 8 * i)) & 0xFFu);
    }
    compressBlock(buffer_.data());

    crypto::Sha256Digest digest{};
    for (size_t i = 0; i < 8; ++i) {
        digest[i * 4]     = static_cast<uint8_t>((state_[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xFFu);
    }
    reset();
    return digest;
}

}  // namespace apchat::v2
