// @component apchat
// @purpose   Uloziste chatu: klic, sifrovany stav a segmenty (AES-256-GCM), nacteni s kontrolou, dvoufazovy zapis s navratem, odlozeni poskozene slozky.
// @depends   crypto, io, util, ap_codec
// @thread    worker
#include <apchat/chat_store.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/crypto/aead.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/io/vfs.h>
#include <ithaca/util/utf8_path.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <set>
#include <system_error>
#include <tuple>
#include <utility>

namespace apchat {
namespace {

namespace fs = std::filesystem;
using codec::CborValue;

constexpr uint8_t     kFormatVersion = 1;
constexpr size_t      kKeySize = 32;
constexpr size_t      kNonceSize = 12;
constexpr uint64_t    kMaxSegmentFile = 4ull << 20;
constexpr uint64_t    kMaxStateFile = 64ull << 20;
constexpr const char* kKeyFile = "key";
constexpr const char* kStateFile = "state";

using StreamKey = std::pair<DeviceId, StreamId>;
using PeerKey = std::tuple<DeviceId, ConversationId, DeviceId, StreamId>;

// Druh poskozeni slozky; Io a Unsupported jsou fatalni, Damaged vede na odlozeni.
enum class LoadFailure : uint8_t { Io, Unsupported, Damaged };

struct LoadError {
    LoadFailure failure = LoadFailure::Damaged;
    std::string part;     // key | state | segment
    std::string reason;   // format | verification
    std::string detail;
};

std::vector<uint8_t> textBytes(std::string_view text) { return std::vector<uint8_t>(text.begin(), text.end()); }

void putU32(std::vector<uint8_t>& out, uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<uint8_t>(value >> shift));
}

uint32_t getU32(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) | (static_cast<uint32_t>(data[2]) << 8) | data[3];
}

template <size_t N>
bool readArray(const CborValue* value, std::array<uint8_t, N>& out) {
    if (value == nullptr || !value->isBytesOfSize(N)) return false;
    std::memcpy(out.data(), value->asBytes().data(), N);
    return true;
}

bool readUnsigned(const CborValue* value, uint64_t& out) {
    if (value == nullptr || !value->isUnsigned()) return false;
    out = value->asUnsigned();
    return true;
}

std::string segmentName(uint32_t number) {
    char name[16];
    std::snprintf(name, sizeof(name), "%08u.seg", number);
    return name;
}

std::string utcStamp() {
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm           tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    char text[32];
    std::strftime(text, sizeof(text), "%Y%m%dT%H%M%SZ", &tm);
    return text;
}

std::vector<uint8_t> segmentAad(const ConversationId& id, uint32_t number) {
    std::vector<uint8_t> aad = textBytes("apchat-segment/1");
    aad.push_back(0);
    aad.insert(aad.end(), id.begin(), id.end());
    putU32(aad, number);
    return aad;
}

bool isLowerHexName(const std::string& name, size_t size) {
    return name.size() == size && std::all_of(name.begin(), name.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// Slozka jen pro uzivatele (POSIX 0700; na Windows dedi ACL slozky profilu). Chyba: Io.
Status makePrivateDirectories(const std::string& directory) {
    std::error_code ec;
    fs::create_directories(util::u8path(directory), ec);
    if (ec) return makeError(ErrorCode::Io, directory + ": " + ec.message());
#if !defined(_WIN32)
    fs::permissions(util::u8path(directory), fs::perms::owner_all, fs::perm_options::replace, ec);
    if (ec) return makeError(ErrorCode::Io, directory + ": " + ec.message());
#endif
    return okStatus();
}

CborValue messageRecord(const StoredMessage& message) {
    CborValue map = CborValue::map();
    map.set("record", CborValue::text("message"));
    map.set("origin_device_id", CborValue::bytes(message.origin_device_id));
    map.set("stream", CborValue::bytes(message.stream));
    map.set("seq", CborValue::unsignedInteger(message.seq));
    map.set("sent_at_ms", CborValue::unsignedInteger(message.sent_at_ms));
    map.set("received_at_ms", CborValue::unsignedInteger(message.received_at_ms));
    map.set("arrival", CborValue::unsignedInteger(message.arrival));
    map.set("text", CborValue::text(message.text));
    return map;
}

bool validText(std::string_view text, size_t max_bytes) {
    return text.size() <= max_bytes && codec::isValidUtf8(text) && isAllowedText(text, true);
}

CborValue contactRecord(const ContactRecord& record) {
    CborValue map = CborValue::map();
    map.set("user_fp", CborValue::bytes(record.user_fp));
    map.set("user_public_key", CborValue::bytes(record.has_key ? ByteView(record.user_public_key) : ByteView()));
    map.set("user_id", CborValue::text(record.user_id));
    map.set("realm", CborValue::text(record.realm));
    map.set("signed_device_list", CborValue::bytes(record.signed_device_list));
    map.set("list_received_at", CborValue::unsignedInteger(record.list_received_at));
    map.set("verified", CborValue::boolean(record.verified));
    map.set("state", CborValue::text(contactStateName(record.state)));
    map.set("alias", CborValue::text(record.alias));
    map.set("suggested_name", CborValue::text(record.suggested_name));
    map.set("handle", CborValue::bytes(record.has_handle ? ByteView(record.handle) : ByteView()));
    map.set("relay_done", CborValue::boolean(record.relay_done));
    map.set("origin_device_id", CborValue::bytes(record.origin_device));
    map.set("counter", CborValue::unsignedInteger(record.counter));
    return map;
}

// Rozebere zaznam kontaktu; false = poskozeny tvar.
bool readContactRecord(const CborValue& item, ContactRecord& out) {
    if (!item.hasExactKeys({"user_fp", "user_public_key", "user_id", "realm", "signed_device_list", "list_received_at", "verified", "state",
                            "alias", "suggested_name", "handle", "relay_done", "origin_device_id", "counter"}))
        return false;
    ContactRecord record;
    const CborValue* key = item.find("user_public_key");
    const CborValue* handle = item.find("handle");
    const CborValue* list = item.find("signed_device_list");
    if (!readArray(item.find("user_fp"), record.user_fp) || !key->isBytes() || !handle->isBytes() || !list->isBytes() ||
        !item.find("user_id")->isText() || !item.find("realm")->isText() || !item.find("verified")->isBoolean() ||
        !item.find("state")->isText() || !item.find("alias")->isText() || !item.find("suggested_name")->isText() ||
        !item.find("relay_done")->isBoolean() || !readUnsigned(item.find("list_received_at"), record.list_received_at) ||
        !readArray(item.find("origin_device_id"), record.origin_device) || !readUnsigned(item.find("counter"), record.counter))
        return false;
    if (key->asBytes().size() != 0 && key->asBytes().size() != record.user_public_key.size()) return false;
    if (handle->asBytes().size() != 0 && handle->asBytes().size() != record.handle.size()) return false;
    if (list->asBytes().size() > (1u << 20)) return false;
    record.has_key = !key->asBytes().empty();
    if (record.has_key) std::memcpy(record.user_public_key.data(), key->asBytes().data(), record.user_public_key.size());
    record.has_handle = !handle->asBytes().empty();
    if (record.has_handle) std::memcpy(record.handle.data(), handle->asBytes().data(), record.handle.size());
    record.signed_device_list = list->asBytes();
    record.user_id = std::string(item.find("user_id")->asText());
    record.realm = std::string(item.find("realm")->asText());
    record.verified = item.find("verified")->asBoolean();
    const std::optional<ContactState> state = parseContactState(item.find("state")->asText());
    if (!state.has_value() || *state == ContactState::PendingIn) return false;
    record.state = *state;
    record.alias = std::string(item.find("alias")->asText());
    record.suggested_name = std::string(item.find("suggested_name")->asText());
    record.relay_done = item.find("relay_done")->asBoolean();
    if (!isUserId(record.user_id) || record.realm.size() > 32 || !validText(record.alias, kMaxAliasBytes) ||
        !validText(record.suggested_name, kMaxAliasBytes))
        return false;
    out = std::move(record);
    return true;
}

}  // namespace

MessagePosition positionOf(const StoredMessage& message) noexcept {
    return MessagePosition{message.sent_at_ms, message.origin_device_id, message.stream, message.seq};
}

Result<crypto::SecretBytes> deriveConversationKey(ByteView master, const ConversationId& id) {
    std::vector<uint8_t> info = textBytes("apchat-store/1");
    info.push_back(0);
    info.insert(info.end(), id.begin(), id.end());
    return crypto::hkdfSha256({}, master, info, 32);
}

Result<crypto::SecretBytes> deriveStateKey(ByteView master) {
    const std::vector<uint8_t> info = textBytes("apchat-state/1");
    return crypto::hkdfSha256({}, master, info, 32);
}

struct ChatStore::Impl {
    struct Segment {
        uint32_t number = 0;
        size_t   first = 0;   // index prvniho zaznamu v records
        size_t   count = 0;
        uint64_t text_bytes = 0;
    };
    struct Snapshot {
        size_t               records = 0;
        std::vector<Segment> segments;
        uint64_t             text_bytes = 0;
    };
    struct AuthorUse {
        size_t   streams = 0;
        uint64_t text_bytes = 0;
        uint64_t records = 0;
    };
    struct Conv {
        ConversationMeta                          meta;
        std::vector<StoredMessage>                records;     // poradi prijmu (arrival = index + 1)
        std::vector<Segment>                      segments;
        std::map<StreamKey, std::vector<size_t>>  by_stream;   // index zaznamu podle seq - 1
        std::set<MessagePosition>                 order;       // poradi zobrazeni (history, last)
        std::map<DeviceId, AuthorUse>             authors;     // kvoty podle autora
        uint64_t                                  text_bytes = 0;
        uint64_t                                  read_arrival = 0;
        std::optional<Snapshot>                   staged;      // pred prvnim append davky
        crypto::SecretBytes                       key;
    };

    bool                           memory = false;
    std::string                    directory;
    crypto::SecretBytes            master;
    StreamId                       own_stream{};
    StoredSettings                 settings;
    std::map<ConversationId, Conv> conversations;
    std::map<PeerKey, uint64_t>    peers;
    ContactData                    contacts;
    std::map<ConversationId, std::set<StreamId>> held;    // proudy, ktere se samy neposilaji (kap. 10 contacts.md)
    std::set<DeviceId>             own_devices;           // jen v pameti (kvota na ucet kontaktu)
    uint64_t                       account_text_quota = kContactAccountTextQuota;
    uint64_t                       account_record_quota = kContactAccountRecordQuota;
    uint64_t                       total_text = 0;
    uint64_t                       total_records = 0;
    bool                           state_dirty = false;
    bool                           fail_writes = false;
    OpenReport                     report;

    std::string path(std::string_view name) const { return util::u8str(util::u8path(directory) / util::u8path(name)); }

    std::string conversationDir(const ConversationId& id) const { return path(codec::toHexLower(id)); }

    Status writeFile(const std::string& file, std::span<const uint8_t> data) {
        if (fail_writes) return makeError(ErrorCode::Io, "write refused (test)");
        if (memory) return okStatus();
        return io::writePrivateFile(file, data);
    }

    const crypto::SecretBytes* keyOf(Conv& conv) {
        if (conv.key.empty()) {
            Result<crypto::SecretBytes> key = deriveConversationKey(master.view(), conv.meta.conversation_id);
            if (!key.ok()) return nullptr;
            conv.key = key.take();
        }
        return &conv.key;
    }

    // ---- zaznamy ----

    uint64_t haveOf(const Conv& conv, const StreamKey& key) const {
        const auto found = conv.by_stream.find(key);
        return found == conv.by_stream.end() ? 0 : found->second.size();
    }

    // Prida zaznam na konec (seq = have + 1 uz overeno). forced = cislo segmentu z disku.
    void addRecord(Conv& conv, StoredMessage message, std::optional<uint32_t> forced) {
        const uint64_t size = message.text.size();
        const bool     fits = !conv.segments.empty() && conv.segments.back().count + 1 <= kSegmentRecords &&
                          conv.segments.back().text_bytes + size <= kSegmentTextBytes;
        if (forced.has_value() ? (conv.segments.empty() || conv.segments.back().number != *forced) : !fits) {
            Segment segment;
            segment.number = forced.has_value() ? *forced : (conv.segments.empty() ? 1 : conv.segments.back().number + 1);
            segment.first = conv.records.size();
            conv.segments.push_back(segment);
        }
        conv.segments.back().count += 1;
        conv.segments.back().text_bytes += size;
        conv.text_bytes += size;
        total_text += size;
        total_records += 1;
        AuthorUse&           author = conv.authors[message.origin_device_id];
        std::vector<size_t>& indices = conv.by_stream[{message.origin_device_id, message.stream}];
        if (indices.empty()) ++author.streams;
        author.text_bytes += size;
        author.records += 1;
        indices.push_back(conv.records.size());
        conv.order.insert(positionOf(message));
        conv.records.push_back(std::move(message));
    }

    void truncate(Conv& conv, size_t keep) {
        while (conv.records.size() > keep) {
            const StoredMessage& message = conv.records.back();
            const StreamKey      key{message.origin_device_id, message.stream};
            auto                 found = conv.by_stream.find(key);
            AuthorUse&           author = conv.authors[message.origin_device_id];
            found->second.pop_back();
            if (found->second.empty()) {
                conv.by_stream.erase(found);
                --author.streams;
            }
            author.text_bytes -= message.text.size();
            author.records -= 1;
            if (author.records == 0) conv.authors.erase(message.origin_device_id);
            conv.order.erase(positionOf(message));
            conv.text_bytes -= message.text.size();
            total_text -= message.text.size();
            total_records -= 1;
            conv.records.pop_back();
        }
    }

    // ---- segmenty ----

    Status writeSegment(Conv& conv, const Segment& segment) {
        CborValue records = CborValue::array();
        for (size_t i = segment.first; i < segment.first + segment.count; ++i) records.append(messageRecord(conv.records[i]));
        const std::vector<uint8_t> plain = codec::encodeCbor(records);
        const crypto::SecretBytes* key = keyOf(conv);
        if (key == nullptr) return makeError(ErrorCode::Internal, "chat key derivation failed");
        std::array<uint8_t, kNonceSize> nonce{};
        Status random = crypto::randomBytes(nonce);
        if (!random.ok()) return random;
        Result<std::vector<uint8_t>> sealed = crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key->view(), nonce,
                                                               segmentAad(conv.meta.conversation_id, segment.number), plain);
        if (!sealed.ok()) return sealed.error();
        std::vector<uint8_t> file = textBytes("APCH");
        file.push_back(kFormatVersion);
        putU32(file, segment.number);
        file.insert(file.end(), nonce.begin(), nonce.end());
        file.insert(file.end(), sealed.value().begin(), sealed.value().end());
        if (!memory && !fail_writes) {
            Status made = makePrivateDirectories(conversationDir(conv.meta.conversation_id));
            if (!made.ok()) return made;
        }
        return writeFile(util::u8str(util::u8path(conversationDir(conv.meta.conversation_id)) / segmentName(segment.number)), file);
    }

    // ---- stav ----

    CborValue stateValue() const {
        CborValue state = CborValue::map();
        state.set("format_version", CborValue::unsignedInteger(kFormatVersion));
        state.set("stream", CborValue::bytes(own_stream));
        CborValue s = CborValue::map();
        s.set("enabled", CborValue::boolean(settings.enabled));
        s.set("visibility", CborValue::text(settings.hidden ? "hidden" : settings.contacts_visible ? "contacts" : "devices"));
        s.set("state", CborValue::text(presenceStateName(settings.state)));
        s.set("note", CborValue::text(settings.note));
        s.set("changed_at", CborValue::unsignedInteger(settings.changed_at));
        state.set("settings", std::move(s));
        CborValue list = CborValue::array();
        CborValue read = CborValue::array();
        for (const auto& [id, conv] : conversations) {
            CborValue item = CborValue::map();
            item.set("conversation_id", CborValue::bytes(id));
            item.set("kind", CborValue::text(conversationKindName(conv.meta.kind)));
            CborValue members = CborValue::array();
            for (const std::string& member : conv.meta.members) members.append(CborValue::text(member));
            item.set("members", std::move(members));
            list.append(std::move(item));
            if (conv.read_arrival != 0) {
                CborValue mark = CborValue::map();
                mark.set("conversation_id", CborValue::bytes(id));
                mark.set("arrival", CborValue::unsignedInteger(conv.read_arrival));
                read.append(std::move(mark));
            }
        }
        state.set("conversations", std::move(list));
        state.set("read", std::move(read));
        CborValue peer_list = CborValue::array();
        auto      it = peers.begin();
        while (it != peers.end()) {
            const DeviceId       device = std::get<0>(it->first);
            const ConversationId id = std::get<1>(it->first);
            CborValue            have = CborValue::array();
            for (; it != peers.end() && std::get<0>(it->first) == device && std::get<1>(it->first) == id; ++it) {
                CborValue entry = CborValue::map();
                entry.set("origin_device_id", CborValue::bytes(std::get<2>(it->first)));
                entry.set("stream", CborValue::bytes(std::get<3>(it->first)));
                entry.set("seq", CborValue::unsignedInteger(it->second));
                have.append(std::move(entry));
            }
            CborValue item = CborValue::map();
            item.set("device_id", CborValue::bytes(device));
            item.set("conversation_id", CborValue::bytes(id));
            item.set("have", std::move(have));
            peer_list.append(std::move(item));
        }
        state.set("peers", std::move(peer_list));
        // Rozsireni formatu 1 (kontakty): klice se zapisuji jen kdyz maji obsah, takze uloziste bez kontaktu je beze zmeny.
        if (!contacts.contacts.empty() || !contacts.blocks.empty()) {
            CborValue records = CborValue::array();
            for (const ContactRecord& record : contacts.contacts) records.append(contactRecord(record));
            CborValue blocks = CborValue::array();
            for (const BlockMark& mark : contacts.blocks) {
                CborValue item = CborValue::map();
                item.set("user_fp", CborValue::bytes(mark.user_fp));
                item.set("user_id", CborValue::text(mark.user_id));
                blocks.append(std::move(item));
            }
            CborValue block = CborValue::map();
            block.set("records", std::move(records));
            block.set("blocks", std::move(blocks));
            state.set("contacts", std::move(block));
        }
        if (!held.empty()) {
            CborValue list_held = CborValue::array();
            for (const auto& [id, streams] : held) {
                if (streams.empty()) continue;
                CborValue item = CborValue::map();
                item.set("conversation_id", CborValue::bytes(id));
                CborValue items = CborValue::array();
                for (const StreamId& stream : streams) items.append(CborValue::bytes(stream));
                item.set("streams", std::move(items));
                list_held.append(std::move(item));
            }
            if (list_held.size() != 0) state.set("held", std::move(list_held));
        }
        return state;
    }

    Status writeState() {
        Result<crypto::SecretBytes> key = deriveStateKey(master.view());
        if (!key.ok()) return key.error();
        std::array<uint8_t, kNonceSize> nonce{};
        Status random = crypto::randomBytes(nonce);
        if (!random.ok()) return random;
        const std::vector<uint8_t>   plain = codec::encodeCbor(stateValue());
        Result<std::vector<uint8_t>> sealed =
            crypto::aeadSeal(crypto::AeadAlgorithm::Aes256Gcm, key.value().view(), nonce, textBytes("apchat-state/1"), plain);
        if (!sealed.ok()) return sealed.error();
        std::vector<uint8_t> file = textBytes("APCS");
        file.push_back(kFormatVersion);
        file.insert(file.end(), nonce.begin(), nonce.end());
        file.insert(file.end(), sealed.value().begin(), sealed.value().end());
        Status written = writeFile(path(kStateFile), file);
        if (written.ok()) state_dirty = false;
        return written;
    }

    // Nacte stav. settings_out dostane nastaveni, i kdyz pak selze neco dalsiho.
    std::optional<LoadError> parseState(const std::vector<uint8_t>& file, std::optional<StoredSettings>& settings_out) {
        const auto damaged = [&](std::string reason, std::string detail) {
            return LoadError{LoadFailure::Damaged, "state", std::move(reason), path(kStateFile) + ": " + detail};
        };
        if (file.size() < 5 + kNonceSize + crypto::kAeadTagSize || std::memcmp(file.data(), "APCS", 4) != 0)
            return damaged("format", "bad header");
        if (file[4] != kFormatVersion)
            return LoadError{LoadFailure::Unsupported, "state", "unsupported", path(kStateFile) + ": newer format"};
        Result<crypto::SecretBytes> key = deriveStateKey(master.view());
        if (!key.ok()) return LoadError{LoadFailure::Io, "state", "io", "key derivation failed"};
        const ByteView data(file);
        Result<crypto::SecretBytes> plain = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key.value().view(), data.subspan(5, kNonceSize),
                                                             textBytes("apchat-state/1"), data.subspan(5 + kNonceSize));
        if (!plain.ok()) return damaged("verification", "authentication failed");
        const Result<CborValue> parsed = codec::decodeCbor(plain.value().view());
        if (!parsed.ok()) return damaged("format", "not CBOR");
        const CborValue& state = parsed.value();
        if (!state.isMap()) return damaged("format", "not a map");
        uint64_t version = 0;
        if (!readUnsigned(state.find("format_version"), version)) return damaged("format", "format_version");
        if (version != kFormatVersion) return LoadError{LoadFailure::Unsupported, "state", "unsupported", path(kStateFile) + ": newer format"};
        // Povinne klice formatu 1; "contacts" a "held" jsou volitelna rozsireni (starsi uloziste je nema).
        for (size_t k = 0; k < state.size(); ++k) {
            const std::string& name = state.keyAt(k);
            if (name != "format_version" && name != "stream" && name != "settings" && name != "conversations" && name != "read" &&
                name != "peers" && name != "contacts" && name != "held")
                return damaged("format", "keys");
        }
        for (const char* required : {"format_version", "stream", "settings", "conversations", "read", "peers"}) {
            if (state.find(required) == nullptr) return damaged("format", "keys");
        }
        if (!readArray(state.find("stream"), own_stream)) return damaged("format", "stream");
        const CborValue* s = state.find("settings");
        StoredSettings   loaded;
        if (!s->hasExactKeys({"enabled", "visibility", "state", "note", "changed_at"}) || !s->find("enabled")->isBoolean() ||
            !s->find("visibility")->isText() || !s->find("state")->isText() || !s->find("note")->isText() ||
            !readUnsigned(s->find("changed_at"), loaded.changed_at))
            return damaged("format", "settings");
        loaded.enabled = s->find("enabled")->asBoolean();
        const std::string_view visibility = s->find("visibility")->asText();
        if (visibility != "hidden" && visibility != "devices" && visibility != "contacts") return damaged("format", "visibility");
        loaded.hidden = visibility == "hidden";
        loaded.contacts_visible = visibility == "contacts";
        const std::optional<PresenceState> presence = parsePresenceState(s->find("state")->asText());
        if (!presence.has_value()) return damaged("format", "state");
        loaded.state = *presence;
        loaded.note = std::string(s->find("note")->asText());
        settings = loaded;
        settings_out = loaded;
        const CborValue* list = state.find("conversations");
        if (!list->isArray()) return damaged("format", "conversations");
        for (size_t i = 0; i < list->size(); ++i) {
            const CborValue& item = list->at(i);
            Conv             conv;
            if (!item.hasExactKeys({"conversation_id", "kind", "members"}) || !readArray(item.find("conversation_id"), conv.meta.conversation_id) ||
                !item.find("kind")->isText() || !item.find("members")->isArray())
                return damaged("format", "conversation");
            const std::optional<ConversationKind> kind = parseConversationKind(item.find("kind")->asText());
            if (!kind.has_value()) return damaged("format", "conversation kind");
            conv.meta.kind = *kind;
            const CborValue* members = item.find("members");
            for (size_t m = 0; m < members->size(); ++m) {
                if (!members->at(m).isText() || !isFingerprintHex(members->at(m).asText())) return damaged("format", "member");
                conv.meta.members.emplace_back(members->at(m).asText());
            }
            const bool members_ok = conv.meta.kind == ConversationKind::Self
                                        ? conv.meta.members.empty()
                                        : conv.meta.members.size() == 2 && conv.meta.members[0] < conv.meta.members[1];
            if (!members_ok) return damaged("format", "members");
            const ConversationId id = conv.meta.conversation_id;
            if (!conversations.emplace(id, std::move(conv)).second) return damaged("format", "duplicate conversation");
        }
        const CborValue* read = state.find("read");
        if (!read->isArray()) return damaged("format", "read");
        for (size_t i = 0; i < read->size(); ++i) {
            ConversationId id{};
            uint64_t       arrival = 0;
            if (!read->at(i).hasExactKeys({"conversation_id", "arrival"}) || !readArray(read->at(i).find("conversation_id"), id) ||
                !readUnsigned(read->at(i).find("arrival"), arrival))
                return damaged("format", "read mark");
            const auto found = conversations.find(id);
            if (found == conversations.end()) return damaged("format", "read mark conversation");
            found->second.read_arrival = arrival;
        }
        const CborValue* peer_list = state.find("peers");
        if (!peer_list->isArray()) return damaged("format", "peers");
        for (size_t i = 0; i < peer_list->size(); ++i) {
            const CborValue& item = peer_list->at(i);
            DeviceId         device{};
            ConversationId   id{};
            if (!item.hasExactKeys({"device_id", "conversation_id", "have"}) || !readArray(item.find("device_id"), device) ||
                !readArray(item.find("conversation_id"), id) || !item.find("have")->isArray())
                return damaged("format", "peer");
            const CborValue* have = item.find("have");
            for (size_t h = 0; h < have->size(); ++h) {
                DeviceId origin{};
                StreamId stream{};
                uint64_t seq = 0;
                if (!have->at(h).hasExactKeys({"origin_device_id", "stream", "seq"}) || !readArray(have->at(h).find("origin_device_id"), origin) ||
                    !readArray(have->at(h).find("stream"), stream) || !readUnsigned(have->at(h).find("seq"), seq))
                    return damaged("format", "peer have");
                if (peers.size() < kMaxPeerEntries) peers[{device, id, origin, stream}] = seq;
            }
        }
        if (const CborValue* block = state.find("contacts")) {
            if (!block->hasExactKeys({"records", "blocks"}) || !block->find("records")->isArray() || !block->find("blocks")->isArray())
                return damaged("format", "contacts");
            const CborValue* records = block->find("records");
            const CborValue* blocks = block->find("blocks");
            if (records->size() > kMaxContacts || blocks->size() > kMaxContacts) return damaged("format", "contacts size");
            for (size_t i = 0; i < records->size(); ++i) {
                ContactRecord record;
                if (!readContactRecord(records->at(i), record)) return damaged("format", "contact record");
                if (findContact(contacts, record.user_fp) != nullptr) return damaged("format", "duplicate contact");
                contacts.contacts.push_back(std::move(record));
            }
            for (size_t i = 0; i < blocks->size(); ++i) {
                BlockMark mark;
                const CborValue& item = blocks->at(i);
                if (!item.hasExactKeys({"user_fp", "user_id"}) || !readArray(item.find("user_fp"), mark.user_fp) || !item.find("user_id")->isText())
                    return damaged("format", "block mark");
                mark.user_id = std::string(item.find("user_id")->asText());
                if (!mark.user_id.empty() && !isUserId(mark.user_id)) return damaged("format", "block mark");
                contacts.blocks.push_back(std::move(mark));
            }
        }
        if (const CborValue* list_held = state.find("held")) {
            if (!list_held->isArray()) return damaged("format", "held");
            for (size_t i = 0; i < list_held->size(); ++i) {
                const CborValue& item = list_held->at(i);
                ConversationId   id{};
                if (!item.hasExactKeys({"conversation_id", "streams"}) || !readArray(item.find("conversation_id"), id) || !item.find("streams")->isArray())
                    return damaged("format", "held entry");
                if (conversations.find(id) == conversations.end()) continue;   // konverzace uz neni: nic se nedrzi
                const CborValue* streams = item.find("streams");
                for (size_t k = 0; k < streams->size(); ++k) {
                    StreamId stream{};
                    if (!readArray(&streams->at(k), stream)) return damaged("format", "held stream");
                    held[id].insert(stream);
                }
            }
        }
        return std::nullopt;
    }

    std::optional<LoadError> loadSegments(Conv& conv) {
        const std::string dir = conversationDir(conv.meta.conversation_id);
        std::error_code   ec;
        if (!fs::is_directory(util::u8path(dir), ec)) return std::nullopt;
        std::set<uint32_t> numbers;
        for (const fs::directory_entry& entry : fs::directory_iterator(util::u8path(dir), ec)) {
            const std::string name = util::u8str(entry.path().filename());
            if (name.size() != 12 || name.substr(8) != ".seg" || !std::all_of(name.begin(), name.begin() + 8, [](char c) { return c >= '0' && c <= '9'; }))
                continue;   // cizi soubory (napr. docasne soubory zapisu) se preskakuji
            numbers.insert(static_cast<uint32_t>(std::stoul(name.substr(0, 8))));
        }
        if (ec) return LoadError{LoadFailure::Io, "segment", "io", dir + ": " + ec.message()};
        uint32_t expected = 1;
        for (const uint32_t number : numbers) {
            const std::string file_path = util::u8str(util::u8path(dir) / segmentName(number));
            const auto damaged = [&](std::string reason, std::string detail) {
                return LoadError{LoadFailure::Damaged, "segment", std::move(reason), file_path + ": " + detail};
            };
            if (number != expected) return damaged("format", "missing segment " + std::to_string(expected));
            ++expected;
            Result<std::vector<uint8_t>> file = io::readAll(io::nativeVfs(), file_path, kMaxSegmentFile);
            if (!file.ok()) return LoadError{readFailure(file.error()), "segment", "io", file_path + ": " + errorText(file.error())};
            const std::vector<uint8_t>& bytes = file.value();
            if (bytes.size() < 9 + kNonceSize + crypto::kAeadTagSize || std::memcmp(bytes.data(), "APCH", 4) != 0)
                return damaged("format", "bad header");
            if (bytes[4] != kFormatVersion) return LoadError{LoadFailure::Unsupported, "segment", "unsupported", file_path + ": newer format"};
            if (getU32(bytes.data() + 5) != number) return damaged("format", "number mismatch");
            const crypto::SecretBytes* key = keyOf(conv);
            if (key == nullptr) return LoadError{LoadFailure::Io, "segment", "io", "key derivation failed"};
            const ByteView data(bytes);
            Result<crypto::SecretBytes> plain = crypto::aeadOpen(crypto::AeadAlgorithm::Aes256Gcm, key->view(), data.subspan(9, kNonceSize),
                                                                 segmentAad(conv.meta.conversation_id, number), data.subspan(9 + kNonceSize));
            if (!plain.ok()) return damaged("verification", "authentication failed");
            const Result<CborValue> parsed = codec::decodeCbor(plain.value().view());
            if (!parsed.ok() || !parsed.value().isArray() || parsed.value().size() == 0) return damaged("format", "records");
            const CborValue& records = parsed.value();
            for (size_t i = 0; i < records.size(); ++i) {
                const CborValue& item = records.at(i);
                StoredMessage    message;
                message.conversation_id = conv.meta.conversation_id;
                if (!item.hasExactKeys({"record", "origin_device_id", "stream", "seq", "sent_at_ms", "received_at_ms", "arrival", "text"}) ||
                    !item.find("record")->isText() || item.find("record")->asText() != "message" ||
                    !readArray(item.find("origin_device_id"), message.origin_device_id) || !readArray(item.find("stream"), message.stream) ||
                    !readUnsigned(item.find("seq"), message.seq) || !readUnsigned(item.find("sent_at_ms"), message.sent_at_ms) ||
                    !readUnsigned(item.find("received_at_ms"), message.received_at_ms) || !readUnsigned(item.find("arrival"), message.arrival) ||
                    !item.find("text")->isText())
                    return damaged("format", "record");
                message.text = std::string(item.find("text")->asText());
                if (message.text.empty() || message.text.size() > kMaxTextBytes || !isAllowedText(message.text, false))
                    return damaged("format", "record text");
                if (message.arrival != conv.records.size() + 1) return damaged("format", "arrival order");
                if (message.seq != haveOf(conv, {message.origin_device_id, message.stream}) + 1) return damaged("format", "stream not contiguous");
                addRecord(conv, std::move(message), number);
            }
        }
        return std::nullopt;
    }

    // Nacte celou slozku (klic uz musi existovat nebo slozka je prazdna).
    // Slozky konverzaci (32 hex malymi); cizi slozky a soubory se ignoruji. nullopt + chyba = Io.
    std::optional<std::vector<ConversationId>> conversationFolders(std::string& error) const {
        std::vector<ConversationId> found;
        std::error_code             ec;
        fs::directory_iterator      it(util::u8path(directory), ec);
        for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
            std::error_code   kind_ec;
            const bool        folder = it->is_directory(kind_ec);
            const std::string name = util::u8str(it->path().filename());
            if (kind_ec) {
                error = util::u8str(it->path()) + ": " + kind_ec.message();
                return std::nullopt;
            }
            if (!folder || !isLowerHexName(name, 32)) continue;
            const Result<std::vector<uint8_t>> bytes = codec::fromHex(name);
            ConversationId                     id{};
            if (!bytes.ok() || bytes.value().size() != id.size()) continue;
            std::memcpy(id.data(), bytes.value().data(), id.size());
            found.push_back(id);
        }
        if (ec) {
            error = directory + ": " + ec.message();
            return std::nullopt;
        }
        return found;
    }

    // Je soubor? Chyba pristupu (ne "neexistuje") vraci Io, aby docasna chyba neodlozila zdravou slozku.
    std::optional<LoadError> fileExists(const char* name, bool& out) const {
        std::error_code ec;
        const fs::file_status status = fs::status(util::u8path(path(name)), ec);
        if (ec && status.type() != fs::file_type::not_found) return LoadError{LoadFailure::Io, name, "io", path(name) + ": " + ec.message()};
        out = status.type() == fs::file_type::regular;
        return std::nullopt;
    }

    // Soubor nad mez = poskozeni (ne Io): jinak by chat uz nikdy nesel otevrit.
    static LoadFailure readFailure(const Error& error) { return error.code == ErrorCode::InvalidArgument ? LoadFailure::Damaged : LoadFailure::Io; }

    std::optional<LoadError> load(std::optional<StoredSettings>& settings_out) {
        bool has_key = false;
        bool has_state = false;
        if (std::optional<LoadError> failed = fileExists(kKeyFile, has_key)) return failed;
        if (std::optional<LoadError> failed = fileExists(kStateFile, has_state)) return failed;
        std::string                                folders_error;
        const std::optional<std::vector<ConversationId>> folders = conversationFolders(folders_error);
        if (!folders.has_value()) return LoadError{LoadFailure::Io, "state", "io", folders_error};
        const bool has_segments = !folders->empty();
        if (!has_key) {
            if (has_state || has_segments) return LoadError{LoadFailure::Damaged, "key", "format", path(kKeyFile) + ": missing"};
            return createFresh();
        }
        Result<std::vector<uint8_t>> key = io::readAll(io::nativeVfs(), path(kKeyFile), 1024);
        if (!key.ok()) return LoadError{readFailure(key.error()), "key", "io", path(kKeyFile) + ": " + errorText(key.error())};
        if (key.value().size() != kKeySize) return LoadError{LoadFailure::Damaged, "key", "format", path(kKeyFile) + ": wrong size"};
        master = crypto::SecretBytes(ByteView(key.value()));
        crypto::secureZero(key.value().data(), key.value().size());
        if (!has_state) {
            if (has_segments) return LoadError{LoadFailure::Damaged, "state", "format", path(kStateFile) + ": missing"};
            return createState();
        }
        Result<std::vector<uint8_t>> state = io::readAll(io::nativeVfs(), path(kStateFile), kMaxStateFile);
        if (!state.ok()) return LoadError{readFailure(state.error()), "state", "io", path(kStateFile) + ": " + errorText(state.error())};
        if (std::optional<LoadError> failed = parseState(state.value(), settings_out)) return failed;
        // Slozky konverzaci, ktere stav nezna (napr. nedokoncene smazani), se nenacitaji; ensureConversation je
        // pred pouzitim smaze.
        for (auto& [id, conv] : conversations) {
            if (std::optional<LoadError> failed = loadSegments(conv)) return failed;
        }
        return std::nullopt;
    }

    std::optional<LoadError> createState() {
        Status random = crypto::randomBytes(own_stream);
        if (!random.ok()) return LoadError{LoadFailure::Io, "state", "io", errorText(random)};
        Status written = writeState();
        if (!written.ok()) return LoadError{LoadFailure::Io, "state", "io", errorText(written)};
        return std::nullopt;
    }

    std::optional<LoadError> createFresh() {
        Result<crypto::SecretBytes> key = crypto::randomSecret(kKeySize);
        if (!key.ok()) return LoadError{LoadFailure::Io, "key", "io", errorText(key.error())};
        master = key.take();
        if (!memory) {
            Status made = makePrivateDirectories(directory);
            if (!made.ok()) return LoadError{LoadFailure::Io, "key", "io", made.message};
        }
        Status written = writeFile(path(kKeyFile), master.view());
        if (!written.ok()) return LoadError{LoadFailure::Io, "key", "io", errorText(written)};
        return createState();
    }

    void dropStaged(Conv& conv) {
        if (!conv.staged.has_value()) return;
        truncate(conv, conv.staged->records);
        conv.segments = conv.staged->segments;
        conv.staged.reset();
    }
};

ChatStore::ChatStore(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
ChatStore::~ChatStore() = default;

bool ChatStore::exists(const std::string& directory) {
    std::error_code ec;
    return fs::is_directory(util::u8path(directory), ec);
}

Result<std::unique_ptr<ChatStore>> ChatStore::open(const Options& options) {
    auto impl = std::make_unique<Impl>();
    impl->memory = options.memory;
    impl->directory = options.directory;
    if (options.memory) {
        if (std::optional<LoadError> failed = impl->createFresh()) return makeError(ErrorCode::Io, failed->detail);
        return std::unique_ptr<ChatStore>(new ChatStore(std::move(impl)));
    }
    if (!exists(options.directory)) {
        if (!options.create) return makeError(ErrorCode::NotFound, "the chat store does not exist: " + options.directory);
        if (std::optional<LoadError> failed = impl->createFresh()) return makeError(ErrorCode::Io, failed->detail);
        return std::unique_ptr<ChatStore>(new ChatStore(std::move(impl)));
    }
    std::optional<StoredSettings> settings;
    std::optional<LoadError>      failed = impl->load(settings);
    if (!failed.has_value()) return std::unique_ptr<ChatStore>(new ChatStore(std::move(impl)));
    if (failed->failure == LoadFailure::Io) return makeError(ErrorCode::Io, failed->detail);
    if (failed->failure == LoadFailure::Unsupported) return makeError(ErrorCode::Unsupported, failed->detail);

    // Poskozeni: slozku odlozit stranou a zalozit novou (historie se doplni synchronizaci).
    const fs::path original = util::u8path(options.directory);
    std::string    base = util::u8str(original.filename()) + ".broken-" + utcStamp();
    std::string    target = base;
    std::error_code ec;
    for (int attempt = 2; fs::exists(original.parent_path() / util::u8path(target), ec); ++attempt) target = base + "-" + std::to_string(attempt);
    fs::rename(original, original.parent_path() / util::u8path(target), ec);
    if (ec) return makeError(ErrorCode::Io, "the damaged chat store cannot be moved aside: " + ec.message());
    auto fresh = std::make_unique<Impl>();
    fresh->directory = options.directory;
    if (settings.has_value()) {
        fresh->settings = *settings;
        if (failed->part == "segment") fresh->contacts = impl->contacts;   // stav se precetl cely: kontakty (pin, seznam) se neztrati; historie se doplni z kontaktu
    }
    if (std::optional<LoadError> created = fresh->createFresh()) return makeError(ErrorCode::Io, created->detail);
    fresh->report = OpenReport{true, target, failed->part, failed->reason, failed->detail};
    return std::unique_ptr<ChatStore>(new ChatStore(std::move(fresh)));
}

const OpenReport& ChatStore::report() const noexcept { return impl_->report; }

StreamId ChatStore::ownStream() const noexcept { return impl_->own_stream; }

Status ChatStore::rotateOwnStream() {
    const StreamId previous = impl_->own_stream;
    Status         random = crypto::randomBytes(impl_->own_stream);
    if (!random.ok()) return random;
    Status written = impl_->writeState();
    if (!written.ok()) impl_->own_stream = previous;
    return written;
}

Status ChatStore::ensureConversation(const ConversationMeta& meta) {
    if (meta.kind == ConversationKind::Contact &&
        !(meta.members.size() == 2 && meta.members[0] < meta.members[1] && isFingerprintHex(meta.members[0]) && isFingerprintHex(meta.members[1])))
        return makeError(ErrorCode::InvalidArgument, "a contact conversation needs two sorted account fingerprints");
    if (meta.kind == ConversationKind::Self && !meta.members.empty()) return makeError(ErrorCode::InvalidArgument, "a self conversation has no members");
    const auto found = impl_->conversations.find(meta.conversation_id);
    if (found != impl_->conversations.end()) {
        if (found->second.meta.kind != meta.kind || found->second.meta.members != meta.members)
            return makeError(ErrorCode::InvalidArgument, "the conversation exists with another kind or members");
        return okStatus();
    }
    if (!impl_->memory) {
        // Zbytek drive smazane konverzace se stejnym id: stare segmenty by se pomichaly s novymi.
        std::error_code ec;
        fs::remove_all(util::u8path(impl_->conversationDir(meta.conversation_id)), ec);
        if (ec) return makeError(ErrorCode::Io, impl_->conversationDir(meta.conversation_id) + ": " + ec.message());
    }
    Impl::Conv conv;
    conv.meta = meta;
    impl_->conversations.emplace(meta.conversation_id, std::move(conv));
    Status written = impl_->writeState();
    if (!written.ok()) impl_->conversations.erase(meta.conversation_id);
    return written;
}

Status ChatStore::deleteConversation(const ConversationId& id) {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return makeError(ErrorCode::NotFound, "unknown conversation");
    if (found->second.staged.has_value()) return makeError(ErrorCode::Busy, "the conversation has uncommitted messages");
    Impl::Conv removed = std::move(found->second);
    impl_->conversations.erase(found);
    std::set<StreamId> removed_held;
    if (const auto held = impl_->held.find(id); held != impl_->held.end()) {
        removed_held = std::move(held->second);
        impl_->held.erase(held);
    }
    std::map<PeerKey, uint64_t> removed_peers;
    for (auto it = impl_->peers.begin(); it != impl_->peers.end();) {
        if (std::get<1>(it->first) == id) {
            removed_peers.insert(*it);
            it = impl_->peers.erase(it);
        } else {
            ++it;
        }
    }
    Status written = impl_->writeState();
    if (!written.ok()) {
        impl_->conversations.emplace(id, std::move(removed));
        impl_->peers.insert(removed_peers.begin(), removed_peers.end());
        if (!removed_held.empty()) impl_->held[id] = std::move(removed_held);
        return written;
    }
    impl_->total_text -= removed.text_bytes;
    impl_->total_records -= removed.records.size();
    if (!impl_->memory) {
        // Stav uz konverzaci nezna: zbytek slozky (selze-li mazani) se pri otevreni ignoruje.
        std::error_code ec;
        fs::remove_all(util::u8path(impl_->conversationDir(id)), ec);
    }
    return okStatus();
}

std::vector<ConversationMeta> ChatStore::conversations() const {
    std::vector<ConversationMeta> result;
    for (const auto& [id, conv] : impl_->conversations) result.push_back(conv.meta);
    return result;
}

std::optional<ConversationMeta> ChatStore::conversation(const ConversationId& id) const {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return std::nullopt;
    return found->second.meta;
}

uint64_t ChatStore::have(const ConversationId& id, const DeviceId& origin, const StreamId& stream) const {
    const auto found = impl_->conversations.find(id);
    return found == impl_->conversations.end() ? 0 : impl_->haveOf(found->second, {origin, stream});
}

std::vector<StreamSeq> ChatStore::haveAll(const ConversationId& id) const {
    std::vector<StreamSeq> result;
    const auto             found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return result;
    for (const auto& [key, indices] : found->second.by_stream) result.push_back(StreamSeq{key.first, key.second, indices.size()});
    return result;
}

Result<bool> ChatStore::append(StoredMessage message) {
    const auto found = impl_->conversations.find(message.conversation_id);
    if (found == impl_->conversations.end()) return makeError(ErrorCode::InvalidArgument, "unknown conversation");
    Impl::Conv&     conv = found->second;
    const StreamKey key{message.origin_device_id, message.stream};
    const uint64_t  have = impl_->haveOf(conv, key);
    if (message.seq <= have) return false;
    if (message.seq != have + 1) return makeError(ErrorCode::InvalidArgument, "the message leaves a gap in its stream");
    if (message.text.empty()) return makeError(ErrorCode::InvalidArgument, "empty message");
    const auto                  used = conv.authors.find(message.origin_device_id);
    const Impl::AuthorUse       none;
    const Impl::AuthorUse&      author = used == conv.authors.end() ? none : used->second;
    if (have == 0 && author.streams >= kMaxStreamsPerAuthor) return makeError(ErrorCode::Busy, "quota: streams of the author");
    if (author.text_bytes + message.text.size() > kAuthorTextQuota || author.records + 1 > kAuthorRecordQuota)
        return makeError(ErrorCode::Busy, "quota: messages of the author");
    if (conv.meta.kind == ConversationKind::Contact && impl_->own_devices.count(message.origin_device_id) == 0) {
        // Ucet kontaktu: soucet vsech jeho zarizeni (kontakt s mnoha zarizenimi nezaplni uloziste).
        uint64_t text = message.text.size();
        uint64_t records = 1;
        for (const auto& [device, use] : conv.authors) {
            if (impl_->own_devices.count(device) != 0) continue;
            text += use.text_bytes;
            records += use.records;
        }
        if (text > impl_->account_text_quota || records > impl_->account_record_quota) return makeError(ErrorCode::Busy, "quota: account of the contact");
    }
    if (impl_->total_text + message.text.size() > kStoreQuota || impl_->total_records + 1 > kStoreRecordQuota)
        return makeError(ErrorCode::Busy, "quota: chat store");
    if (!conv.staged.has_value()) conv.staged = Impl::Snapshot{conv.records.size(), conv.segments, conv.text_bytes};
    message.arrival = conv.records.size() + 1;
    impl_->addRecord(conv, std::move(message), std::nullopt);
    return true;
}

CommitResult ChatStore::commit() {
    CommitResult result;
    for (auto& [id, conv] : impl_->conversations) {
        if (!conv.staged.has_value()) continue;
        const Impl::Snapshot snapshot = *conv.staged;
        // Prvni dotceny segment: ten, ve kterem je prvni pripraveny zaznam.
        size_t first_segment = 0;
        while (first_segment < conv.segments.size() &&
               conv.segments[first_segment].first + conv.segments[first_segment].count <= snapshot.records)
            ++first_segment;
        size_t keep = conv.records.size();
        Status status;
        for (size_t s = first_segment; s < conv.segments.size(); ++s) {
            status = impl_->writeSegment(conv, conv.segments[s]);
            if (!status.ok()) {
                keep = std::max(snapshot.records, conv.segments[s].first);
                break;
            }
        }
        if (status.ok()) {
            for (size_t i = snapshot.records; i < conv.records.size(); ++i) result.committed.push_back(conv.records[i]);
            conv.staged.reset();
            continue;
        }
        // Navrat: zpet na snimek a znovu pridat jen to, co je trvale zapsane.
        std::vector<StoredMessage> durable(conv.records.begin() + static_cast<std::ptrdiff_t>(snapshot.records),
                                           conv.records.begin() + static_cast<std::ptrdiff_t>(keep));
        impl_->dropStaged(conv);
        for (StoredMessage& message : durable) {
            result.committed.push_back(message);
            impl_->addRecord(conv, std::move(message), std::nullopt);
        }
        if (result.status.ok()) result.status = status;
    }
    return result;
}

const StoredMessage* ChatStore::find(const ConversationId& id, const DeviceId& origin, const StreamId& stream, uint64_t seq) const {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end() || seq == 0) return nullptr;
    const auto indices = found->second.by_stream.find({origin, stream});
    if (indices == found->second.by_stream.end() || seq > indices->second.size()) return nullptr;
    return &found->second.records[indices->second[seq - 1]];
}

std::vector<StoredMessage> ChatStore::history(const ConversationId& id, size_t limit, const std::optional<MessagePosition>& before) const {
    std::vector<StoredMessage> result;
    const auto                 found = impl_->conversations.find(id);
    if (found == impl_->conversations.end() || limit == 0) return result;
    const Impl::Conv& conv = found->second;
    auto              end = before.has_value() ? conv.order.lower_bound(*before) : conv.order.end();
    while (end != conv.order.begin() && result.size() < limit) {
        --end;
        result.push_back(*find(id, end->origin_device_id, end->stream, end->seq));
    }
    std::reverse(result.begin(), result.end());
    return result;
}

uint64_t ChatStore::count(const ConversationId& id) const {
    const auto found = impl_->conversations.find(id);
    return found == impl_->conversations.end() ? 0 : found->second.records.size();
}

std::optional<StoredMessage> ChatStore::last(const ConversationId& id) const {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end() || found->second.order.empty()) return std::nullopt;
    const MessagePosition& top = *found->second.order.rbegin();
    return *find(id, top.origin_device_id, top.stream, top.seq);
}

uint64_t ChatStore::lastSentAt(const ConversationId& id, const DeviceId& origin, const StreamId& stream) const {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return 0;
    const auto indices = found->second.by_stream.find({origin, stream});
    if (indices == found->second.by_stream.end()) return 0;
    return found->second.records[indices->second.back()].sent_at_ms;
}

uint64_t ChatStore::unread(const ConversationId& id, const DeviceId& self) const {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return 0;
    // Zaznamy jsou v poradi prijmu: staci projit ty za znackou precteni.
    const std::vector<StoredMessage>& records = found->second.records;
    uint64_t                          count = 0;
    for (size_t i = static_cast<size_t>(std::min<uint64_t>(found->second.read_arrival, records.size())); i < records.size(); ++i) {
        if (records[i].origin_device_id != self) ++count;
    }
    return count;
}

Status ChatStore::markRead(const ConversationId& id) {
    const auto found = impl_->conversations.find(id);
    if (found == impl_->conversations.end()) return makeError(ErrorCode::NotFound, "unknown conversation");
    const uint64_t mark = found->second.records.size();
    if (mark == found->second.read_arrival) return okStatus();
    const uint64_t previous = found->second.read_arrival;
    found->second.read_arrival = mark;
    Status written = impl_->writeState();
    if (!written.ok()) found->second.read_arrival = previous;
    return written;
}

uint64_t ChatStore::peerHave(const DeviceId& peer, const ConversationId& id, const DeviceId& origin, const StreamId& stream) const {
    const auto found = impl_->peers.find({peer, id, origin, stream});
    return found == impl_->peers.end() ? 0 : found->second;
}

void ChatStore::setPeerHave(const DeviceId& peer, const ConversationId& id, const DeviceId& origin, const StreamId& stream, uint64_t seq) {
    const uint64_t mine = have(id, origin, stream);
    seq = std::min(seq, mine);   // protejsek nema vic, nez existuje (a cizi proudy si nepamatuji)
    if (seq == 0) return;
    const PeerKey key{peer, id, origin, stream};
    auto          found = impl_->peers.find(key);
    if (found == impl_->peers.end()) {
        if (impl_->peers.size() >= kMaxPeerEntries) return;
        found = impl_->peers.emplace(key, 0).first;
    }
    if (seq > found->second) {
        found->second = seq;
        impl_->state_dirty = true;
    }
}

ContactData ChatStore::contactData() const { return impl_->contacts; }

Status ChatStore::setContactData(ContactData data) {
    // pending_in se neuklada (zadost po restartu zanika, docs/contacts.md kap. 3.4).
    data.contacts.erase(std::remove_if(data.contacts.begin(), data.contacts.end(),
                                       [](const ContactRecord& record) { return record.state == ContactState::PendingIn; }),
                        data.contacts.end());
    if (data.contacts.size() > kMaxContacts || data.blocks.size() > kMaxContacts) return makeError(ErrorCode::Busy, "quota: contacts");
    std::set<Fingerprint> seen;
    for (const ContactRecord& record : data.contacts) {
        if (!seen.insert(record.user_fp).second) return makeError(ErrorCode::InvalidArgument, "duplicate contact");
        if (!isUserId(record.user_id) || !validText(record.alias, kMaxAliasBytes) || !validText(record.suggested_name, kMaxAliasBytes) ||
            record.realm.size() > 32 || record.signed_device_list.size() > (1u << 20))
            return makeError(ErrorCode::InvalidArgument, "invalid contact record");
    }
    ContactData previous = std::move(impl_->contacts);
    impl_->contacts = std::move(data);
    Status written = impl_->writeState();
    if (!written.ok()) impl_->contacts = std::move(previous);
    return written;
}

Status ChatStore::holdStream(const ConversationId& id, const StreamId& stream) {
    if (impl_->conversations.find(id) == impl_->conversations.end()) return makeError(ErrorCode::NotFound, "unknown conversation");
    const bool inserted = impl_->held[id].insert(stream).second;
    if (!inserted) return okStatus();
    Status written = impl_->writeState();
    if (!written.ok()) {
        impl_->held[id].erase(stream);
        if (impl_->held[id].empty()) impl_->held.erase(id);
    }
    return written;
}

Status ChatStore::releaseHeld(const ConversationId& id) {
    const auto found = impl_->held.find(id);
    if (found == impl_->held.end()) return okStatus();
    std::set<StreamId> previous = std::move(found->second);
    impl_->held.erase(found);
    Status written = impl_->writeState();
    if (!written.ok()) impl_->held[id] = std::move(previous);
    return written;
}

std::vector<StreamId> ChatStore::heldStreams(const ConversationId& id) const {
    const auto found = impl_->held.find(id);
    if (found == impl_->held.end()) return {};
    return std::vector<StreamId>(found->second.begin(), found->second.end());
}

bool ChatStore::isHeld(const ConversationId& id, const StreamId& stream) const {
    const auto found = impl_->held.find(id);
    return found != impl_->held.end() && found->second.count(stream) != 0;
}

void ChatStore::setOwnDevices(std::vector<DeviceId> devices) { impl_->own_devices = std::set<DeviceId>(devices.begin(), devices.end()); }

void ChatStore::setContactAccountQuotaForTest(uint64_t text_bytes, uint64_t records) noexcept {
    impl_->account_text_quota = text_bytes;
    impl_->account_record_quota = records;
}

StoredSettings ChatStore::settings() const { return impl_->settings; }

Status ChatStore::setSettings(const StoredSettings& settings) {
    const StoredSettings previous = impl_->settings;
    impl_->settings = settings;
    Status written = impl_->writeState();
    if (!written.ok()) impl_->settings = previous;
    return written;
}

Status ChatStore::flushState() {
    if (!impl_->state_dirty) return okStatus();
    return impl_->writeState();
}

bool ChatStore::stateDirty() const noexcept { return impl_->state_dirty; }

void ChatStore::setWriteFailureForTest(bool fail) noexcept { impl_->fail_writes = fail; }

}  // namespace apchat
