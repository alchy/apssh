// @component apchat-tests
// @purpose   Automat relace chatu bez site: dva a tri automaty proti sobe v pameti, sync po castech, okno, odmitnute proudy, obnovena kopie, chyby protejsku a casovace.
// @depends   apchat
// @thread    test
#include <apchat/chat_peer.h>

#include <doctest.h>

#include <algorithm>

namespace chat = apchat;

namespace {

chat::DeviceId device(uint8_t fill) {
    chat::DeviceId id{};
    id.fill(fill);
    return id;
}

const chat::DeviceId kA = device(0x11);
const chat::DeviceId kB = device(0x22);
const chat::DeviceId kC = device(0x33);
const chat::DeviceId kX = device(0x44);

// Ucet pro zkousku: otisk uzivatelskeho klice = 64 hex z prvniho bajtu id zarizeni (kA -> 1111...).
std::string userOf(const chat::DeviceId& device_id) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 32; ++i) {
        out += digits[device_id[0] >> 4];
        out += digits[device_id[0] & 15];
    }
    return out;
}

// Konverzace contact dvou uctu (zde pojmenovanych podle zarizeni); vlastni zarizeni ji sdileji cela.
chat::ConversationId pairId(const chat::DeviceId& a, const chat::DeviceId& b) {
    ithaca::Result<chat::ConversationId> id = chat::contactConversationId(userOf(a), userOf(b));
    REQUIRE(id.ok());
    return id.value();
}

chat::ConversationMeta pairMeta(const chat::DeviceId& a, const chat::DeviceId& b) {
    std::vector<std::string> members{userOf(a), userOf(b)};
    std::sort(members.begin(), members.end());
    return {pairId(a, b), chat::ConversationKind::Contact, members};
}

chat::ConversationMeta selfMeta() {
    ithaca::Result<chat::ConversationId> id = chat::selfConversationId("u_0123456789abcdef0123456789abcdef");
    REQUIRE(id.ok());
    return {id.value(), chat::ConversationKind::Self, {}};
}

std::unique_ptr<chat::ChatStore> memoryStore() {
    ithaca::Result<std::unique_ptr<chat::ChatStore>> store = chat::ChatStore::open({"", true, true});
    REQUIRE(store.ok());
    return store.take();
}

chat::StreamId streamOf(uint8_t fill) {
    chat::StreamId id{};
    id.fill(fill);
    return id;
}

void addMessages(chat::ChatStore& store, const chat::ConversationMeta& meta, const chat::DeviceId& origin, const chat::StreamId& stream,
                 uint64_t from, uint64_t to, size_t text_size = 4, uint64_t sent = 1000) {
    REQUIRE(store.ensureConversation(meta).ok());
    for (uint64_t seq = from; seq <= to; ++seq) {
        chat::StoredMessage m;
        m.conversation_id = meta.conversation_id;
        m.origin_device_id = origin;
        m.stream = stream;
        m.seq = seq;
        m.sent_at_ms = sent;
        m.received_at_ms = sent;
        m.text = std::string(text_size, 'm');
        REQUIRE(store.append(std::move(m)).ok());
    }
    REQUIRE(store.commit().status.ok());
}

struct Side {
    std::unique_ptr<chat::ChatStore> store = memoryStore();
    chat::DeviceId                   id{};
    std::unique_ptr<chat::ChatPeer>  peer;
    std::vector<chat::PeerOutput>    outputs;

    void connect(const chat::DeviceId& other, std::vector<chat::ConversationMeta> shared, std::vector<chat::DeviceId> account,
                 std::vector<uint16_t> versions = {chat::kProtocolVersion}, bool enabled = true, chat::PeerTime now = {}) {
        for (const chat::ConversationMeta& meta : shared) REQUIRE(store->ensureConversation(meta).ok());
        chat::PeerContext context;
        context.self_device_id = id;
        context.peer_device_id = other;
        context.shared = std::move(shared);
        context.account_devices = std::move(account);
        context.protocol_versions = std::move(versions);
        context.enabled = enabled;
        peer = std::make_unique<chat::ChatPeer>(*store, context, chat::PeerLimits{}, now);
        outputs.clear();
    }

    template <typename T>
    std::vector<T> all() const {
        std::vector<T> found;
        for (const chat::PeerOutput& output : outputs) {
            if (const T* item = std::get_if<T>(&output)) found.push_back(*item);
        }
        return found;
    }
};

void feed(Side& side, const std::vector<uint8_t>& bytes, chat::PeerTime now = {}) {
    std::vector<chat::PeerOutput> out = side.peer->receive(bytes, now);
    side.outputs.insert(side.outputs.end(), out.begin(), out.end());
}

// Pumpuje A <-> B, dokud oba nemaji co poslat.
void pump(Side& a, Side& b, chat::PeerTime now = {}) {
    for (int round = 0; round < 10000; ++round) {
        const std::vector<uint8_t> from_a = a.peer->takeOutput(1u << 20, now);
        if (!from_a.empty()) feed(b, from_a, now);
        const std::vector<uint8_t> from_b = b.peer->takeOutput(1u << 20, now);
        if (!from_b.empty()) feed(a, from_b, now);
        if (from_a.empty() && from_b.empty()) return;
    }
    FAIL("pump did not settle");
}

std::vector<chat::Frame> framesOf(const std::vector<uint8_t>& bytes) {
    chat::FrameReader reader;
    REQUIRE(reader.feed(bytes).ok());
    std::vector<chat::Frame> frames;
    while (std::optional<std::vector<uint8_t>> body = reader.next()) {
        ithaca::Result<chat::Frame> frame = chat::decodeFrame(*body);
        REQUIRE(frame.ok());
        frames.push_back(frame.take());
    }
    return frames;
}

template <typename T>
std::vector<T> framesOfType(const std::vector<uint8_t>& bytes) {
    std::vector<T> found;
    for (const chat::Frame& frame : framesOf(bytes)) {
        if (const T* item = std::get_if<T>(&frame)) found.push_back(*item);
    }
    return found;
}

std::vector<uint8_t> wire(const chat::Frame& frame) {
    ithaca::Result<std::vector<uint8_t>> body = chat::encodeFrame(frame);
    REQUIRE(body.ok());
    return chat::withLength(body.value());
}

std::vector<uint8_t> join(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const std::vector<uint8_t>& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

std::vector<uint8_t> helloFrom(const chat::DeviceId& id, std::vector<uint16_t> versions = {1}) {
    return wire(chat::HelloFrame{std::move(versions), id});
}

std::vector<uint8_t> emptySync(const chat::ConversationMeta& meta) {
    return wire(chat::SyncFrame{meta.conversation_id, meta.kind, {}, false});
}

chat::MessageFrame messageFrame(const chat::ConversationId& id, const chat::DeviceId& origin, const chat::StreamId& stream, uint64_t seq,
                                uint64_t sent = 1000) {
    return chat::MessageFrame{id, origin, stream, seq, sent, "text"};
}

std::optional<chat::ByeReason> byeIn(const std::vector<uint8_t>& bytes) {
    for (const chat::ByeFrame& bye : framesOfType<chat::ByeFrame>(bytes)) return bye.reason;
    return std::nullopt;
}

std::optional<chat::Refusal> refusalOf(const Side& side) {
    const std::vector<chat::PeerRefused> refused = side.all<chat::PeerRefused>();
    if (refused.empty()) return std::nullopt;
    return refused.front().refusal;
}

}  // namespace

TEST_CASE("chat peer starts with hello or with bye disabled") {
    Side a;
    a.id = kA;
    a.connect(kB, {pairMeta(kA, kB)}, {kA, kB});
    CHECK(a.peer->takeOutput(1u << 20, {}) == wire(chat::HelloFrame{{1}, kA}));
    CHECK(a.peer->state() == chat::ChatPeer::State::AwaitHello);

    Side off;
    off.id = kA;
    off.connect(kB, {pairMeta(kA, kB)}, {kA, kB}, {1}, false);
    CHECK(off.peer->state() == chat::ChatPeer::State::Closing);
    CHECK(off.peer->takeOutput(1u << 20, {}) == wire(chat::ByeFrame{chat::ByeReason::Disabled}));
    CHECK(off.peer->closed());
}

TEST_CASE("chat peers synchronise a device conversation") {
    Side a, b;
    a.id = kA;
    b.id = kB;
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::StreamId         stream = a.store->ownStream();
    addMessages(*a.store, meta, kA, stream, 1, 3);
    a.connect(kB, {meta}, {kA, kB});
    b.connect(kA, {meta}, {kA, kB});
    pump(a, b);

    const std::vector<chat::PeerStored> stored = b.all<chat::PeerStored>();
    REQUIRE(stored.size() == 3);
    for (uint64_t i = 0; i < 3; ++i) CHECK(stored[i].message.seq == i + 1);
    CHECK(b.store->have(meta.conversation_id, kA, stream) == 3);
    const std::vector<chat::PeerAcked> acked = a.all<chat::PeerAcked>();
    REQUIRE_FALSE(acked.empty());
    CHECK(acked.back().have == 3);
    CHECK(a.store->peerHave(kB, meta.conversation_id, kA, stream) == 3);
    CHECK(a.peer->counters().messages_sent == 3);
    CHECK(b.peer->counters().messages_sent == 0);
    CHECK(a.all<chat::PeerOpened>().size() == 1);
    CHECK(a.peer->synced());
    CHECK(b.peer->synced());
    CHECK(a.all<chat::PeerBehind>().empty());
}

TEST_CASE("chat notes reach a third device through another") {
    const chat::ConversationMeta notes = selfMeta();
    const std::vector<chat::DeviceId> account{kA, kB, kC};
    Side a, b, c;
    a.id = kA;
    b.id = kB;
    c.id = kC;
    const chat::StreamId stream = a.store->ownStream();
    addMessages(*a.store, notes, kA, stream, 1, 2);
    a.connect(kB, {notes, pairMeta(kA, kB)}, account);
    b.connect(kA, {notes, pairMeta(kA, kB)}, account);
    pump(a, b);
    CHECK(b.store->have(notes.conversation_id, kA, stream) == 2);

    b.connect(kC, {notes, pairMeta(kB, kC)}, account);
    c.connect(kB, {notes, pairMeta(kB, kC)}, account);
    pump(b, c);
    CHECK(c.store->have(notes.conversation_id, kA, stream) == 2);
    CHECK(c.store->find(notes.conversation_id, kA, stream, 1)->origin_device_id == kA);
}

TEST_CASE("chat notes from an author outside the receiver's list are refused without closing") {
    const chat::ConversationMeta notes = selfMeta();
    Side b, c;
    b.id = kB;
    c.id = kC;
    const chat::StreamId x_stream = streamOf(0x44);
    addMessages(*b.store, notes, kX, x_stream, 1, 1);
    b.connect(kC, {notes}, {kB, kC, kX});
    c.connect(kB, {notes}, {kB, kC});
    pump(b, c);
    CHECK(c.store->have(notes.conversation_id, kX, x_stream) == 0);
    CHECK(c.peer->counters().messages_ignored == 1);
    CHECK(b.peer->counters().messages_sent == 1);
    CHECK(b.peer->state() == chat::ChatPeer::State::Open);
    CHECK(c.peer->state() == chat::ChatPeer::State::Open);
    CHECK(b.store->peerHave(kC, notes.conversation_id, kX, x_stream) == 0);
}

TEST_CASE("chat peer notices a restored old copy of its own stream") {
    Side a, b;
    a.id = kA;
    b.id = kB;
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::StreamId         stream = a.store->ownStream();
    addMessages(*a.store, meta, kA, stream, 1, 2);
    addMessages(*b.store, meta, kA, stream, 1, 5);
    a.connect(kB, {meta}, {kA, kB});
    b.connect(kA, {meta}, {kA, kB});
    pump(a, b);
    CHECK_FALSE(a.all<chat::PeerBehind>().empty());
    // Do aktualniho proudu se zpravy od protejsku nepisou (jinak by protejsek mohl psat za mne).
    CHECK(a.store->have(meta.conversation_id, kA, stream) == 2);
    CHECK(b.peer->counters().streams_refused == 1);
    // Po vymene proudu je stary proud obycejna historie a dorovna se.
    REQUIRE(a.store->rotateOwnStream().ok());
    a.connect(kB, {meta}, {kA, kB});
    b.connect(kA, {meta}, {kA, kB});
    pump(a, b);
    CHECK(a.store->have(meta.conversation_id, kA, stream) == 5);
}

// Smazana konverzace: vlastni zpravy aktualniho proudu se od protejsku vrati jen do jineho nez aktualniho
// proudu. Protejsek posle sync i zpravy casto v jedne davce (pod zatezi skoro vzdy); bez vymeny proudu
// pred relaci je pak odmitne a vrati je az dalsi relace (po necinnosti 120 s). Proto deleteConversation
// proud vymeni hned.
TEST_CASE("chat peer gets own messages of a deleted conversation back in one batch only after the stream is rotated") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    for (const bool rotate : {false, true}) {
        CAPTURE(rotate);
        Side a, b;
        a.id = kA;
        b.id = kB;
        const chat::StreamId own = a.store->ownStream();
        addMessages(*a.store, meta, kA, own, 1, 1);
        addMessages(*b.store, meta, kA, own, 1, 1);
        addMessages(*b.store, meta, kB, b.store->ownStream(), 1, 1);
        REQUIRE(a.store->deleteConversation(cid).ok());
        if (rotate) REQUIRE(a.store->rotateOwnStream().ok());
        a.connect(kB, {meta}, {kA, kB});
        b.connect(kA, {meta}, {kA, kB});
        // Hello se krizi; B posle hello a sync, A (zpozdene vlakno) je jeste necte.
        const std::vector<uint8_t> hello_a = a.peer->takeOutput(1u << 20, {});
        const std::vector<uint8_t> hello_b = b.peer->takeOutput(1u << 20, {});
        feed(b, hello_a);
        const std::vector<uint8_t> sync_b = b.peer->takeOutput(1u << 20, {});
        // A precte jen hello od B a posle svou sync; B pak posle zpravy.
        feed(a, hello_b);
        feed(b, a.peer->takeOutput(1u << 20, {}));
        const std::vector<uint8_t> messages_b = b.peer->takeOutput(1u << 20, {});
        REQUIRE(framesOfType<chat::SyncFrame>(sync_b).size() == 1);
        REQUIRE(framesOfType<chat::MessageFrame>(messages_b).size() == 2);
        feed(a, join({sync_b, messages_b}));   // sync i obe zpravy v jedne davce
        CHECK(a.store->have(cid, kB, b.store->ownStream()) == 1);
        CHECK(a.store->have(cid, kA, own) == (rotate ? 1u : 0u));
        CHECK(a.all<chat::PeerBehind>().empty() == rotate);
    }
}

TEST_CASE("chat peer does not let the other side write into its current stream") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    Side a;
    a.id = kA;
    const chat::StreamId own = a.store->ownStream();
    addMessages(*a.store, meta, kA, own, 1, 1);
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {});
    // Podvrzena zprava "ode mne" s casem v roce 9999 by jinak zamkla cas vsech mych dalsich zprav.
    feed(a, join({helloFrom(kB), wire(messageFrame(meta.conversation_id, kA, own, 2, 253402300799000ull))}));
    CHECK(a.store->have(meta.conversation_id, kA, own) == 1);
    CHECK(a.store->lastSentAt(meta.conversation_id, kA, own) == 1000);
    CHECK_FALSE(a.all<chat::PeerBehind>().empty());
    const std::vector<chat::AckFrame> acks = framesOfType<chat::AckFrame>(a.peer->takeOutput(1u << 20, {}));
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].have == 1);
    CHECK(acks[0].received == 2);
    CHECK(a.peer->state() == chat::ChatPeer::State::Open);
}

TEST_CASE("chat peer clamps what the other side claims to have") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    Side a;
    a.id = kA;
    const chat::StreamId own = a.store->ownStream();
    addMessages(*a.store, meta, kA, own, 1, 2);
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {});
    feed(a, join({helloFrom(kB), emptySync(meta)}));
    (void)a.peer->takeOutput(1u << 20, {});

    SUBCASE("ack beyond what was written: no false delivery, no new stream") {
        feed(a, wire(chat::AckFrame{cid, kA, own, 1000000, 1000000}));
        const std::vector<chat::PeerAcked> acked = a.all<chat::PeerAcked>();
        REQUIRE(acked.size() == 1);
        CHECK(acked[0].have == 2);
        CHECK(a.store->peerHave(kB, cid, kA, own) == 2);
        CHECK(a.all<chat::PeerBehind>().empty());
        // Dalsi zpravu protejsek nema: neni "dorucena".
        addMessages(*a.store, meta, kA, own, 3, 3);
        CHECK(a.store->peerHave(kB, cid, kA, own) == 2);
    }
    SUBCASE("ack for streams that do not exist is not remembered") {
        for (uint8_t i = 1; i <= 50; ++i) feed(a, wire(chat::AckFrame{cid, kB, streamOf(i), 5, 5}));
        for (uint8_t i = 1; i <= 50; ++i) CHECK(a.store->peerHave(kB, cid, kB, streamOf(i)) == 0);
        CHECK(a.all<chat::PeerAcked>().empty());
    }
}

TEST_CASE("chat peer limits the sync of one conversation") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    Side a;
    a.id = kA;
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {});
    feed(a, helloFrom(kB));
    std::vector<chat::StreamSeq> part;
    for (uint32_t i = 0; i < chat::kMaxHaveEntries; ++i) {
        chat::StreamId stream{};
        stream[0] = static_cast<uint8_t>(i >> 8);
        stream[1] = static_cast<uint8_t>(i);
        part.push_back({kB, stream, 1});
    }
    std::sort(part.begin(), part.end(), [](const chat::StreamSeq& x, const chat::StreamSeq& y) { return x.stream < y.stream; });
    for (int round = 0; round < 200 && a.all<chat::PeerClosed>().empty(); ++round) feed(a, wire(chat::SyncFrame{meta.conversation_id, meta.kind, part, true}));
    CHECK(refusalOf(a) == chat::Refusal::HaveOrder);
    CHECK(a.store->peerHave(kB, meta.conversation_id, kB, part[0].stream) == 0);
}

TEST_CASE("chat peer versions and echo") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    SUBCASE("common version") {
        Side a, b;
        a.id = kA;
        b.id = kB;
        a.connect(kB, {meta}, {kA, kB}, {1});
        b.connect(kA, {meta}, {kA, kB}, {1, 2});
        pump(a, b);
        REQUIRE(a.all<chat::PeerOpened>().size() == 1);
        REQUIRE(b.all<chat::PeerOpened>().size() == 1);
        CHECK(a.all<chat::PeerOpened>()[0].protocol_version == 1);
        CHECK(b.all<chat::PeerOpened>()[0].protocol_version == 1);
        CHECK(b.peer->protocolVersion() == 1);
    }
    SUBCASE("no common version") {
        Side a;
        a.id = kA;
        a.connect(kB, {meta}, {kA, kB}, {2});
        (void)a.peer->takeOutput(1u << 20, {});
        feed(a, helloFrom(kB, {1}));
        CHECK(refusalOf(a) == chat::Refusal::Version);
        CHECK(byeIn(a.peer->takeOutput(1u << 20, {})) == chat::ByeReason::VersionIncompatible);
    }
    SUBCASE("echo of the own hello") {
        Side a;
        a.id = kA;
        a.connect(kB, {meta}, {kA, kB});
        feed(a, a.peer->takeOutput(1u << 20, {}));
        CHECK(refusalOf(a) == chat::Refusal::HelloIdentity);
        CHECK(byeIn(a.peer->takeOutput(1u << 20, {})) == chat::ByeReason::Invalid);
        CHECK(a.peer->closed());
    }
}

TEST_CASE("chat peer refuses frames that break the rules") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    const chat::StreamId         stream = streamOf(0xa1);
    Side b;
    b.id = kB;
    b.connect(kA, {meta}, {kA, kB});

    SUBCASE("hello missing") {
        feed(b, wire(chat::AckFrame{cid, kA, stream, 1, 1}));
        CHECK(refusalOf(b) == chat::Refusal::HelloMissing);
    }
    SUBCASE("conversation not shared") {
        feed(b, join({helloFrom(kA), wire(messageFrame(pairId(kB, kX), kB, stream, 1))}));
        CHECK(refusalOf(b) == chat::Refusal::NotMember);
    }
    SUBCASE("time goes back in a stream") {
        feed(b, join({helloFrom(kA), wire(messageFrame(cid, kA, stream, 1, 2000)), wire(messageFrame(cid, kA, stream, 2, 1000))}));
        CHECK(refusalOf(b) == chat::Refusal::TimeOrder);
        CHECK(b.store->have(cid, kA, stream) == 1);   // prvni zprava davky je platna a zapsana
    }
    SUBCASE("second full sync") {
        feed(b, join({helloFrom(kA), emptySync(meta), emptySync(meta)}));
        CHECK(refusalOf(b) == chat::Refusal::SyncRepeated);
    }
    SUBCASE("wrong kind") {
        feed(b, join({helloFrom(kA), wire(chat::SyncFrame{cid, chat::ConversationKind::Self, {}, false})}));
        CHECK(refusalOf(b) == chat::Refusal::ConversationKind);
    }
    SUBCASE("second hello") {
        feed(b, join({helloFrom(kA), helloFrom(kA)}));
        CHECK(refusalOf(b) == chat::Refusal::HelloRepeated);
    }
    SUBCASE("too many frames at once") {
        std::vector<uint8_t> bytes = helloFrom(kA);
        const std::vector<uint8_t> typing = wire(chat::TypingFrame{cid, false});
        for (int i = 0; i < 400; ++i) bytes.insert(bytes.end(), typing.begin(), typing.end());
        feed(b, bytes);
        CHECK(refusalOf(b) == chat::Refusal::Rate);
        std::vector<uint8_t> out = b.peer->takeOutput(1u << 20, {});
        CHECK(byeIn(out) == chat::ByeReason::Limit);
    }
    SUBCASE("broken length") {
        feed(b, std::vector<uint8_t>{0x00, 0x00});
        CHECK(refusalOf(b) == chat::Refusal::FrameLength);
    }
    REQUIRE(b.all<chat::PeerClosed>().size() == 1);
    if (refusalOf(b) != chat::Refusal::Rate) {
        (void)b.peer->takeOutput(1u << 20, {});   // hello, je-li jeste ve fronte, se uz neposle
    }
    CHECK(b.peer->state() != chat::ChatPeer::State::Open);
}

TEST_CASE("chat peer acks gaps and duplicates with what it has") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    const chat::StreamId         stream = streamOf(0xa1);
    Side b;
    b.id = kB;
    addMessages(*b.store, meta, kA, stream, 1, 1);
    b.connect(kA, {meta}, {kA, kB});
    (void)b.peer->takeOutput(1u << 20, {});
    feed(b, join({helloFrom(kA), wire(messageFrame(cid, kA, stream, 3))}));
    std::vector<chat::AckFrame> acks = framesOfType<chat::AckFrame>(b.peer->takeOutput(1u << 20, {}));
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].received == 3);
    CHECK(acks[0].have == 1);
    CHECK(b.peer->state() == chat::ChatPeer::State::Open);
    feed(b, wire(messageFrame(cid, kA, stream, 1)));
    acks = framesOfType<chat::AckFrame>(b.peer->takeOutput(1u << 20, {}));
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].received == 1);
    CHECK(acks[0].have == 1);
    CHECK(b.store->have(cid, kA, stream) == 1);
}

TEST_CASE("chat peer sends sync in parts and messages only after the last part") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    Side b;
    b.id = kB;
    for (uint8_t i = 0; i < 70; ++i) addMessages(*b.store, meta, kB, streamOf(i), 1, 1);
    b.connect(kA, {meta}, {kA, kB});
    (void)b.peer->takeOutput(1u << 20, {});
    feed(b, helloFrom(kA));
    const std::vector<uint8_t>   out = b.peer->takeOutput(1u << 20, {});
    std::vector<chat::SyncFrame> syncs = framesOfType<chat::SyncFrame>(out);
    REQUIRE(syncs.size() == 2);
    CHECK(syncs[0].have.size() == 64);
    CHECK(syncs[0].more);
    CHECK(syncs[1].have.size() == 6);
    CHECK_FALSE(syncs[1].more);
    CHECK(framesOfType<chat::MessageFrame>(out).empty());   // A jeste neposlal svou sync

    // A ma 70 proudu: B posle zpravy az po druhe casti sync od A.
    Side a;
    a.id = kA;
    for (uint8_t i = 0; i < 70; ++i) addMessages(*a.store, meta, kA, streamOf(i), 1, 1);
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {});
    feed(a, helloFrom(kB));
    const std::vector<chat::Frame> a_frames = framesOf(a.peer->takeOutput(1u << 20, {}));
    std::vector<std::vector<uint8_t>> a_syncs;
    for (const chat::Frame& frame : a_frames) {
        if (std::holds_alternative<chat::SyncFrame>(frame)) a_syncs.push_back(wire(frame));
    }
    REQUIRE(a_syncs.size() == 2);
    feed(b, a_syncs[0]);
    CHECK(framesOfType<chat::MessageFrame>(b.peer->takeOutput(1u << 20, {})).empty());
    feed(b, a_syncs[1]);
    CHECK(framesOfType<chat::MessageFrame>(b.peer->takeOutput(1u << 20, {})).size() == 70);
}

TEST_CASE("chat peer keeps the window and times out without acks") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    Side a;
    a.id = kA;
    const chat::StreamId stream = a.store->ownStream();
    addMessages(*a.store, meta, kA, stream, 1, 100, 8000, 1765700000000);
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {0, 0});
    feed(a, join({helloFrom(kB), emptySync(meta)}), {0, 0});
    std::vector<uint8_t> out = a.peer->takeOutput(1u << 24, {0, 0});
    std::vector<chat::MessageFrame> messages = framesOfType<chat::MessageFrame>(out);
    REQUIRE(messages.size() == 32);
    CHECK(wire(messages[0]).size() == 8149);
    CHECK(framesOfType<chat::MessageFrame>(a.peer->takeOutput(1u << 24, {100, 100})).empty());

    feed(a, wire(chat::AckFrame{cid, kA, stream, 2, 2}), {1000, 1000});
    messages = framesOfType<chat::MessageFrame>(a.peer->takeOutput(1u << 24, {1000, 1000}));
    REQUIRE(messages.size() == 2);
    CHECK(messages[0].seq == 33);

    CHECK(a.peer->tick({59999, 59999}).empty());
    std::vector<chat::PeerOutput> closed = a.peer->tick({60000, 60000});
    REQUIRE(closed.size() == 1);
    CHECK(std::get<chat::PeerClosed>(closed[0]).reason == chat::ByeReason::Timeout);
    CHECK(byeIn(a.peer->takeOutput(1u << 20, {60000, 60000})) == chat::ByeReason::Timeout);
}

TEST_CASE("chat peer refused stream is not sent again in the session") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    Side a;
    a.id = kA;
    const chat::StreamId stream = a.store->ownStream();
    addMessages(*a.store, meta, kA, stream, 1, 3);
    a.connect(kB, {meta}, {kA, kB});
    (void)a.peer->takeOutput(1u << 20, {});
    feed(a, join({helloFrom(kB), emptySync(meta)}));
    CHECK(framesOfType<chat::MessageFrame>(a.peer->takeOutput(1u << 20, {})).size() == 3);
    feed(a, wire(chat::AckFrame{cid, kA, stream, 3, 0}));
    CHECK(a.peer->takeOutput(1u << 20, {}).empty());
    CHECK(a.peer->state() == chat::ChatPeer::State::Open);
    CHECK(a.peer->tick({60000, 60000}).empty());   // okno je prazdne: zadny timeout
    std::vector<chat::PeerOutput> idle = a.peer->tick({120000, 120000});
    REQUIRE(idle.size() == 1);
    CHECK(std::get<chat::PeerClosed>(idle[0]).reason == chat::ByeReason::Idle);
}

TEST_CASE("chat peer presence") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    Side a;
    a.id = kA;
    a.connect(kB, {meta}, {kA, kB});
    SUBCASE("hidden") {
        a.peer->setPresence(std::nullopt);
        (void)a.peer->takeOutput(1u << 20, {});
        feed(a, helloFrom(kB));
        CHECK(framesOfType<chat::PresenceFrame>(a.peer->takeOutput(1u << 20, {})).empty());
    }
    SUBCASE("visible") {
        a.peer->setPresence(chat::PresenceFrame{chat::PresenceState::Away, "", 1765700000});
        (void)a.peer->takeOutput(1u << 20, {});
        feed(a, helloFrom(kB));
        const std::vector<chat::Frame> frames = framesOf(a.peer->takeOutput(1u << 20, {}));
        REQUIRE(frames.size() == 2);
        CHECK(std::holds_alternative<chat::PresenceFrame>(frames[0]));
        CHECK(std::holds_alternative<chat::SyncFrame>(frames[1]));
        a.peer->setPresence(chat::PresenceFrame{chat::PresenceState::Busy, "porada", 1765700100});
        const std::vector<chat::PresenceFrame> next = framesOfType<chat::PresenceFrame>(a.peer->takeOutput(1u << 20, {}));
        REQUIRE(next.size() == 1);
        CHECK(next[0].note == "porada");
        feed(a, wire(chat::PresenceFrame{chat::PresenceState::Busy, "x", 5}));
        REQUIRE(a.all<chat::PeerPresence>().size() == 1);
        CHECK(a.all<chat::PeerPresence>()[0].presence.note == "x");
    }
}

TEST_CASE("chat peer timers") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    SUBCASE("no hello") {
        Side a;
        a.id = kA;
        a.connect(kB, {meta}, {kA, kB});
        (void)a.peer->takeOutput(1u << 20, {});
        CHECK(a.peer->tick({9999, 9999}).empty());
        CHECK(a.peer->tick({10000, 10000}).size() == 1);
        CHECK(byeIn(a.peer->takeOutput(1u << 20, {10000, 10000})) == chat::ByeReason::Timeout);
    }
    SUBCASE("idle") {
        Side a, b;
        a.id = kA;
        b.id = kB;
        a.connect(kB, {meta}, {kA, kB});
        b.connect(kA, {meta}, {kA, kB});
        pump(a, b);
        CHECK(a.peer->tick({119999, 119999}).empty());
        std::vector<chat::PeerOutput> out = a.peer->tick({120000, 120000});
        REQUIRE(out.size() == 1);
        CHECK(std::get<chat::PeerClosed>(out[0]).reason == chat::ByeReason::Idle);
        pump(a, b, {120000, 120000});
        REQUIRE(b.all<chat::PeerClosed>().size() == 1);
        CHECK(b.all<chat::PeerClosed>()[0].by_peer);
        CHECK(b.all<chat::PeerClosed>()[0].reason == chat::ByeReason::Idle);
        CHECK(a.peer->closed());
        CHECK(b.peer->closed());
    }
    SUBCASE("typing") {
        Side a;
        a.id = kA;
        a.connect(kB, {meta}, {kA, kB});
        (void)a.peer->takeOutput(1u << 20, {});
        feed(a, join({helloFrom(kB), emptySync(meta), wire(chat::TypingFrame{cid, true})}), {1000, 1000});
        REQUIRE(a.all<chat::PeerTyping>().size() == 1);
        CHECK(a.all<chat::PeerTyping>()[0].active);
        CHECK(a.peer->tick({6999, 6999}).empty());
        std::vector<chat::PeerOutput> expired = a.peer->tick({7000, 7000});
        REQUIRE(expired.size() == 1);
        CHECK_FALSE(std::get<chat::PeerTyping>(expired[0]).active);

        (void)a.peer->takeOutput(1u << 20, {7000, 7000});
        a.peer->setTyping(cid, true, {8000, 8000});
        a.peer->setTyping(cid, true, {8400, 8400});
        a.peer->setTyping(cid, true, {8900, 8900});
        std::vector<chat::TypingFrame> typing = framesOfType<chat::TypingFrame>(a.peer->takeOutput(1u << 20, {8900, 8900}));
        REQUIRE(typing.size() == 1);
        CHECK(typing[0].active);
        (void)a.peer->tick({13899, 13899});
        CHECK(a.peer->takeOutput(1u << 20, {13899, 13899}).empty());
        (void)a.peer->tick({13900, 13900});
        typing = framesOfType<chat::TypingFrame>(a.peer->takeOutput(1u << 20, {13900, 13900}));
        REQUIRE(typing.size() == 1);
        CHECK_FALSE(typing[0].active);
    }
}

TEST_CASE("chat peer closes with storage when the write fails") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    const chat::ConversationId   cid = meta.conversation_id;
    const chat::StreamId         stream = streamOf(0xa1);
    Side b;
    b.id = kB;
    b.connect(kA, {meta}, {kA, kB});
    (void)b.peer->takeOutput(1u << 20, {});
    b.store->setWriteFailureForTest(true);
    feed(b, join({helloFrom(kA), wire(messageFrame(cid, kA, stream, 1))}));
    REQUIRE(b.all<chat::PeerStorage>().size() == 1);
    CHECK(b.all<chat::PeerStorage>()[0].reason == "io");
    REQUIRE(b.all<chat::PeerClosed>().size() == 1);
    CHECK(b.all<chat::PeerClosed>()[0].reason == chat::ByeReason::Storage);
    const std::vector<uint8_t> out = b.peer->takeOutput(1u << 20, {});
    CHECK(byeIn(out) == chat::ByeReason::Storage);
    CHECK(framesOfType<chat::AckFrame>(out).empty());
    CHECK(b.store->have(cid, kA, stream) == 0);
    CHECK(b.all<chat::PeerStored>().empty());
}

TEST_CASE("chat peer reports a transport end without bye once") {
    const chat::ConversationMeta meta = pairMeta(kA, kB);
    Side a;
    a.id = kA;
    a.connect(kB, {meta}, {kA, kB});
    std::vector<chat::PeerOutput> out = a.peer->transportClosed();
    REQUIRE(out.size() == 1);
    CHECK(std::get<chat::PeerClosed>(out[0]).network);
    CHECK(a.peer->transportClosed().empty());
    CHECK(a.peer->closed());
}

TEST_CASE("chat peer takes from a peer only authors of that peer's own account") {
    // Kontakt X (ucet userOf(kX)) a ja (A, ucet userOf(kA)) sdilime konverzaci contact. X posle zpravu
    // jako by ji psalo moje zarizeni A a zpravu sveho zarizeni: prvni se zahodi, druha ulozi.
    const chat::ConversationMeta meta = pairMeta(kA, kX);
    Side a, x;
    a.id = kA;
    x.id = kX;
    const chat::StreamId forged = streamOf(0x5a);
    const chat::StreamId honest = streamOf(0x5b);
    addMessages(*x.store, meta, kA, forged, 1, 1);
    addMessages(*x.store, meta, kX, honest, 1, 1);
    a.connect(kX, {meta}, {kA});
    {
        chat::PeerContext context = a.peer->context();
        context.self_user_id = userOf(kA);
        context.contact_devices[userOf(kX)] = {kX};
        a.peer = std::make_unique<chat::ChatPeer>(*a.store, context, chat::PeerLimits{}, chat::PeerTime{});
    }
    x.connect(kA, {meta}, {kX, kA});   // nepratelsky protejsek tvrdi, ze A je v jeho seznamu
    pump(a, x);
    CHECK(a.store->have(meta.conversation_id, kA, forged) == 0);
    CHECK(a.store->have(meta.conversation_id, kX, honest) == 1);

    SUBCASE("my own device does not forward a contact's messages") {
        Side b;
        b.id = kB;
        addMessages(*b.store, meta, kX, honest, 1, 1);
        Side a2;
        a2.id = kA;
        a2.connect(kB, {meta}, {kA, kB});
        b.connect(kA, {meta}, {kA, kB});
        pump(a2, b);
        CHECK(a2.store->have(meta.conversation_id, kX, honest) == 0);
    }
}
