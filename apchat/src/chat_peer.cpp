// @component apchat
// @purpose   Automat jedne relace chatu: kontrola ramcu a stavu, prijem davky (append, commit, ack), sync po castech, okno zprav, odmitnute proudy, casovace a bye.
// @depends   -
// @thread    worker
#include <apchat/chat_peer.h>

#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <tuple>

namespace apchat {
namespace {

using StreamKey = std::pair<DeviceId, StreamId>;
using FullKey = std::tuple<ConversationId, DeviceId, StreamId>;

struct ConvState {
    ConversationMeta              meta;
    bool                          peer_synced = false;   // prisla posledni cast sync protejsku
    size_t                        sync_entries = 0;      // polozek have v sync teto relace
    std::map<StreamKey, uint64_t> next;                  // prvni seq, ktery protejsek mozna nema (chybi = 1)
};

struct Unacked {
    FullKey  key;
    uint64_t seq = 0;
    size_t   size = 0;
    uint64_t sent_ms = 0;
};

struct LocalTyping {
    uint64_t last_call_ms = 0;
    uint64_t last_sent_true_ms = 0;
    bool     sent_true = false;
};

template <typename Frame>
std::vector<uint8_t> framed(const Frame& frame) {
    Result<std::vector<uint8_t>> body = encodeFrame(apchat::Frame(frame));
    if (!body.ok()) return {};
    return withLength(body.value());
}

}  // namespace

struct ChatPeer::Impl {
    ChatStore&  store;
    PeerContext context;
    PeerLimits  limits;

    State       state = State::AwaitHello;
    uint16_t    version = 0;
    FrameReader reader;
    bool        reported_closed = false;
    Counters    counters;

    // ---- vystup ----
    std::optional<ByeReason>                bye_out;
    bool                                    hello_out = false;
    std::vector<FullKey>                    ack_order;
    std::map<FullKey, AckFrame>             acks;
    std::optional<PresenceFrame>            presence_out;
    std::deque<SyncFrame>                   sync_out;
    std::map<ConversationId, bool>          typing_out;

    // ---- relace ----
    std::map<ConversationId, ConvState>     conversations;
    std::set<FullKey>                       refused;
    std::deque<Unacked>                     unacked;
    size_t                                  window_used = 0;
    double                                  tokens = 0;
    uint64_t                                bucket_ms = 0;
    uint64_t                                started_ms = 0;
    uint64_t                                activity_ms = 0;
    std::optional<PresenceFrame>            presence;   // nullopt = skryty
    std::map<ConversationId, LocalTyping>   local_typing;
    std::map<ConversationId, uint64_t>      remote_typing;   // posledni active = true

    Impl(ChatStore& s, PeerContext c, PeerLimits l) : store(s), context(std::move(c)), limits(l) {}

    // Autor zprav, ktere smi tento protejsek predat: jen zarizeni JEHO uctu. Vlastni zarizeni predava
    // zpravy meho uctu (a nic od kontaktu - mezi ucty se nepreposila); zarizeni kontaktu jen zpravy
    // zarizeni kontaktu, ktera nejsou v mem seznamu, a jen v nasi konverzaci contact. Jinak by kontakt
    // mohl psat za me nebo potlacit moje zpravy.
    bool authorAllowed(const ConvState& conv, const DeviceId& origin) const {
        const auto in = [](const std::vector<DeviceId>& list, const DeviceId& id) { return std::find(list.begin(), list.end(), id) != list.end(); };
        if (in(context.account_devices, context.peer_device_id)) return in(context.account_devices, origin);
        if (conv.meta.kind != ConversationKind::Contact || in(context.account_devices, origin)) return false;
        for (const std::string& member : conv.meta.members) {
            if (member == context.self_user_id) continue;
            const auto found = context.contact_devices.find(member);
            if (found != context.contact_devices.end() && in(found->second, context.peer_device_id)) return in(found->second, origin);
        }
        return false;
    }

    // Co smime protejsku POSLAT: vlastnimu zarizeni zpravy mych zarizeni; kontaktu v nasi konverzaci contact take zpravy mych
    // zarizeni (zpravy zarizeni jineho kontaktu mu nepreposilame - kazdy je ma od svych zarizeni).
    bool sendAllowed(const ConvState& conv, const DeviceId& origin) const {
        const auto in = [](const std::vector<DeviceId>& list, const DeviceId& id) { return std::find(list.begin(), list.end(), id) != list.end(); };
        if (!in(context.account_devices, origin)) return false;
        if (in(context.account_devices, context.peer_device_id)) return true;
        return conv.meta.kind == ConversationKind::Contact;
    }

    void finishClose(std::vector<PeerOutput>& out, ByeReason reason, bool by_peer, bool network) {
        if (reported_closed) return;
        reported_closed = true;
        out.push_back(PeerClosed{reason, by_peer, network});
    }

    void closeWith(std::vector<PeerOutput>& out, ByeReason reason) {
        if (state == State::Closing || state == State::Closed) return;
        bye_out = reason;
        state = State::Closing;
        finishClose(out, reason, false, false);
    }

    void refuse(std::vector<PeerOutput>& out, Refusal refusal) {
        if (state == State::Closing || state == State::Closed) return;
        out.push_back(PeerRefused{refusal});
        closeWith(out, refusal == Refusal::Rate ? ByeReason::Limit
                       : refusal == Refusal::Version ? ByeReason::VersionIncompatible
                                                     : ByeReason::Invalid);
    }

    void enterOpen(std::vector<PeerOutput>& out) {
        state = State::Open;
        out.push_back(PeerOpened{version});
        if (presence.has_value()) presence_out = presence;
        for (const ConversationMeta& meta : context.shared) {
            const std::vector<StreamSeq> have = store.haveAll(meta.conversation_id);
            size_t                       index = 0;
            do {
                SyncFrame frame;
                frame.conversation_id = meta.conversation_id;
                frame.kind = meta.kind;
                const size_t end = std::min(have.size(), index + kMaxHaveEntries);
                frame.have.assign(have.begin() + static_cast<std::ptrdiff_t>(index), have.begin() + static_cast<std::ptrdiff_t>(end));
                index = end;
                frame.more = index < have.size();
                sync_out.push_back(std::move(frame));
            } while (index < have.size());
        }
    }

    ConvState* sharedConversation(std::vector<PeerOutput>& out, const ConversationId& id) {
        const auto found = conversations.find(id);
        if (found == conversations.end()) {
            refuse(out, Refusal::NotMember);
            return nullptr;
        }
        return &found->second;
    }

    // Kurzor jen pro proudy, ktere mam, a nejvys za muj konec: mapa neroste o cizi proudy.
    void raiseNext(ConvState& conv, const ConversationId& id, const StreamKey& key, uint64_t proven) {
        const uint64_t mine = store.have(id, key.first, key.second);
        if (mine == 0) return;
        uint64_t& next = conv.next.try_emplace(key, 1).first->second;
        next = std::max(next, std::min(proven, mine) + 1);
    }

    bool ownCurrentStream(const DeviceId& origin, const StreamId& stream) const {
        return origin == context.self_device_id && stream == store.ownStream();
    }

    bool checkBehind(const ConversationId& id, const DeviceId& origin, const StreamId& stream, uint64_t peer_has) const {
        return ownCurrentStream(origin, stream) && peer_has > store.have(id, origin, stream);
    }

    void queueAck(const AckFrame& ack) {
        const FullKey key{ack.conversation_id, ack.origin_device_id, ack.stream};
        if (acks.find(key) == acks.end()) ack_order.push_back(key);
        acks[key] = ack;
    }

    // Jeden ramec. received = nejvyssi seq z proudu v teto davce (pro ack).
    void handle(std::vector<PeerOutput>& out, Frame frame, std::map<FullKey, uint64_t>& received, std::set<ConversationId>& behind,
                PeerTime now) {
        if (std::holds_alternative<ByeFrame>(frame)) {
            const ByeReason reason = std::get<ByeFrame>(frame).reason;
            state = State::Closed;
            bye_out.reset();
            finishClose(out, reason, true, false);
            return;
        }
        if (state == State::AwaitHello) {
            HelloFrame* hello = std::get_if<HelloFrame>(&frame);
            if (hello == nullptr) return refuse(out, Refusal::HelloMissing);
            if (hello->device_id != context.peer_device_id) return refuse(out, Refusal::HelloIdentity);
            for (auto it = context.protocol_versions.rbegin(); it != context.protocol_versions.rend(); ++it) {
                if (std::find(hello->protocol_versions.begin(), hello->protocol_versions.end(), *it) != hello->protocol_versions.end()) {
                    version = *it;
                    break;
                }
            }
            if (version == 0) return refuse(out, Refusal::Version);
            return enterOpen(out);
        }
        if (std::holds_alternative<HelloFrame>(frame)) return refuse(out, Refusal::HelloRepeated);

        if (SyncFrame* sync = std::get_if<SyncFrame>(&frame)) {
            ConvState* conv = sharedConversation(out, sync->conversation_id);
            if (conv == nullptr) return;
            if (conv->meta.kind != sync->kind) return refuse(out, Refusal::ConversationKind);
            if (conv->peer_synced) return refuse(out, Refusal::SyncRepeated);
            conv->sync_entries += sync->have.size();
            if (conv->sync_entries > limits.max_sync_entries) return refuse(out, Refusal::HaveOrder);
            for (const StreamSeq& item : sync->have) {
                raiseNext(*conv, sync->conversation_id, {item.origin_device_id, item.stream}, item.seq);
                store.setPeerHave(context.peer_device_id, sync->conversation_id, item.origin_device_id, item.stream, item.seq);
                if (checkBehind(sync->conversation_id, item.origin_device_id, item.stream, item.seq)) behind.insert(sync->conversation_id);
            }
            if (!sync->more) conv->peer_synced = true;
            return;
        }
        if (MessageFrame* message = std::get_if<MessageFrame>(&frame)) {
            ConvState* conv = sharedConversation(out, message->conversation_id);
            if (conv == nullptr) return;
            const FullKey key{message->conversation_id, message->origin_device_id, message->stream};
            uint64_t& top = received[key];
            top = std::max(top, message->seq);
            if (ownCurrentStream(message->origin_device_id, message->stream)) {
                // Do meho aktualniho proudu pise jen toto zarizeni. Neulozit (ack s have < received) a
                // proud vymenit: bud je moje kopie stara (vracena zaloha), nebo protejsek lze.
                ++counters.messages_ignored;
                behind.insert(message->conversation_id);
                return;
            }
            // Protejsek ma prefix proudu do seq; zapamatovat (oriznute na to, co mam) i u duplicity.
            raiseNext(*conv, message->conversation_id, {message->origin_device_id, message->stream}, message->seq);
            store.setPeerHave(context.peer_device_id, message->conversation_id, message->origin_device_id, message->stream, message->seq);
            if (!authorAllowed(*conv, message->origin_device_id)) {
                ++counters.messages_ignored;   // autor mimo seznamy clenu (napr. odvolane zarizeni)
                return;
            }
            const uint64_t have = store.have(message->conversation_id, message->origin_device_id, message->stream);
            if (message->seq != have + 1) {
                ++counters.messages_ignored;   // duplicita nebo dira
                return;
            }
            if (message->seq >= 2) {
                const StoredMessage* previous = store.find(message->conversation_id, message->origin_device_id, message->stream, message->seq - 1);
                if (previous != nullptr && previous->sent_at_ms > message->sent_at_ms) return refuse(out, Refusal::TimeOrder);
            }
            StoredMessage stored;
            stored.conversation_id = message->conversation_id;
            stored.origin_device_id = message->origin_device_id;
            stored.stream = message->stream;
            stored.seq = message->seq;
            stored.sent_at_ms = message->sent_at_ms;
            stored.received_at_ms = now.wall_ms;
            stored.text = std::move(message->text);
            Result<bool> appended = store.append(std::move(stored));
            if (appended.ok()) {
                raiseNext(*conv, message->conversation_id, {message->origin_device_id, message->stream}, message->seq);
                store.setPeerHave(context.peer_device_id, message->conversation_id, message->origin_device_id, message->stream, message->seq);
            } else {
                if (appended.error().code == ErrorCode::Busy) {
                    out.push_back(PeerStorage{"segment", "quota", appended.error().message});
                    closeWith(out, ByeReason::Storage);
                } else {
                    ++counters.messages_ignored;
                }
            }
            return;
        }
        if (AckFrame* ack = std::get_if<AckFrame>(&frame)) {
            ConvState* conv = sharedConversation(out, ack->conversation_id);
            if (conv == nullptr) return;
            const FullKey key{ack->conversation_id, ack->origin_device_id, ack->stream};
            const uint64_t mine = store.have(ack->conversation_id, ack->origin_device_id, ack->stream);
            if (mine == 0) return;   // proud, ktery nemam: nic jsem z nej neposlal
            const bool stream_refused = ack->have < ack->received;
            if (stream_refused && refused.insert(key).second) ++counters.streams_refused;
            for (auto it = unacked.begin(); it != unacked.end();) {
                if (it->key == key && (stream_refused || it->seq <= ack->received)) {
                    window_used -= it->size;
                    it = unacked.erase(it);
                } else {
                    ++it;
                }
            }
            // Protejsek nemuze mit vic, nez mam ja (u meho proudu: nez jsem kdy napsal). Vymenu proudu
            // spousti jen sync - ack s prilis velkym have se jen orizne.
            const uint64_t proven = std::min(ack->have, mine);
            if (proven > 0) {
                raiseNext(*conv, ack->conversation_id, {ack->origin_device_id, ack->stream}, proven);
                const uint64_t before = store.peerHave(context.peer_device_id, ack->conversation_id, ack->origin_device_id, ack->stream);
                store.setPeerHave(context.peer_device_id, ack->conversation_id, ack->origin_device_id, ack->stream, proven);
                if (proven > before) out.push_back(PeerAcked{ack->conversation_id, ack->origin_device_id, ack->stream, proven});
            }
            return;
        }
        if (PresenceFrame* presence_frame = std::get_if<PresenceFrame>(&frame)) {
            out.push_back(PeerPresence{std::move(*presence_frame)});
            return;
        }
        if (TypingFrame* typing = std::get_if<TypingFrame>(&frame)) {
            if (sharedConversation(out, typing->conversation_id) == nullptr) return;
            const bool was = remote_typing.count(typing->conversation_id) > 0;
            if (typing->active) {
                remote_typing[typing->conversation_id] = now.steady_ms;
            } else {
                remote_typing.erase(typing->conversation_id);
            }
            if (was != typing->active) out.push_back(PeerTyping{typing->conversation_id, typing->active});
            return;
        }
    }

    bool takeToken(uint64_t now_ms) {
        if (now_ms > bucket_ms) {
            tokens = std::min(static_cast<double>(limits.burst_frames),
                              tokens + static_cast<double>(now_ms - bucket_ms) * static_cast<double>(limits.frames_per_second) / 1000.0);
            bucket_ms = now_ms;
        }
        if (tokens < 1.0) return false;
        tokens -= 1.0;
        return true;
    }

    // Dalsi zprava k odeslani (bez ohledu na okno), nebo nullptr.
    const StoredMessage* nextMessage(FullKey* key_out) const {
        for (const auto& [id, conv] : conversations) {
            if (!conv.peer_synced) continue;
            for (const StreamSeq& stream : store.haveAll(id)) {
                const FullKey key{id, stream.origin_device_id, stream.stream};
                if (refused.count(key) > 0 || !sendAllowed(conv, stream.origin_device_id)) continue;
                // Proud drzeny po odpojeni kontaktu (kap. 10) se sam neposila; odesle ho az vyslovne resend_undelivered.
                if (stream.origin_device_id == context.self_device_id && store.isHeld(id, stream.stream)) continue;
                const auto     found = conv.next.find({stream.origin_device_id, stream.stream});
                const uint64_t next = found == conv.next.end() ? 1 : found->second;
                if (next > stream.seq) continue;
                if (key_out != nullptr) *key_out = key;
                return store.find(id, stream.origin_device_id, stream.stream, next);
            }
        }
        return nullptr;
    }

    bool outputQueued() const {
        return bye_out.has_value() || hello_out || !acks.empty() || presence_out.has_value() || !sync_out.empty() || !typing_out.empty();
    }
};

ChatPeer::ChatPeer(ChatStore& store, PeerContext context, PeerLimits limits, PeerTime now)
    : impl_(std::make_unique<Impl>(store, std::move(context), limits)) {
    Impl& s = *impl_;
    s.tokens = static_cast<double>(limits.burst_frames);
    s.bucket_ms = now.steady_ms;
    s.started_ms = now.steady_ms;
    s.activity_ms = now.steady_ms;
    for (const ConversationMeta& meta : s.context.shared) s.conversations[meta.conversation_id].meta = meta;
    if (!s.context.enabled) {
        s.bye_out = ByeReason::Disabled;
        s.state = State::Closing;
        s.reported_closed = true;   // sluzba o tom vi sama
    } else {
        s.hello_out = true;
    }
}

ChatPeer::~ChatPeer() = default;

std::vector<PeerOutput> ChatPeer::receive(ByteView data, PeerTime now) {
    Impl&                   s = *impl_;
    std::vector<PeerOutput> out;
    if (s.state == State::Closing || s.state == State::Closed) return out;
    if (Status fed = s.reader.feed(data); !fed.ok()) {
        s.refuse(out, Refusal::FrameLength);
        return out;
    }
    std::map<FullKey, uint64_t> received;
    std::set<ConversationId>    behind;
    while (s.state == State::AwaitHello || s.state == State::Open) {
        std::optional<std::vector<uint8_t>> body = s.reader.next();
        if (!body.has_value()) break;
        ++s.counters.frames_received;
        s.activity_ms = now.steady_ms;
        if (!s.takeToken(now.steady_ms)) {
            s.refuse(out, Refusal::Rate);
            break;
        }
        Result<Frame> frame = decodeFrame(*body);
        if (!frame.ok()) {
            const std::string& name = frame.error().message;
            Refusal            refusal = Refusal::Decode;
            for (uint8_t i = 0; i <= static_cast<uint8_t>(Refusal::Rate); ++i) {
                if (name == refusalName(static_cast<Refusal>(i))) refusal = static_cast<Refusal>(i);
            }
            s.refuse(out, refusal);
            break;
        }
        s.handle(out, frame.take(), received, behind, now);
    }

    // Konec davky: zapsat, ohlasit, potvrdit.
    CommitResult committed = s.store.commit();
    for (StoredMessage& message : committed.committed) {
        ++s.counters.messages_received;
        out.push_back(PeerStored{std::move(message)});
    }
    if (!committed.status.ok()) {
        out.push_back(PeerStorage{"segment", "io", committed.status.message});
        s.closeWith(out, ByeReason::Storage);
    }
    if (s.state == State::Open) {
        for (const auto& [key, top] : received) {
            AckFrame ack;
            ack.conversation_id = std::get<0>(key);
            ack.origin_device_id = std::get<1>(key);
            ack.stream = std::get<2>(key);
            ack.received = top;
            ack.have = s.store.have(ack.conversation_id, ack.origin_device_id, ack.stream);
            s.queueAck(ack);
        }
    }
    for (const ConversationId& id : behind) out.push_back(PeerBehind{id});
    return out;
}

std::vector<uint8_t> ChatPeer::takeOutput(size_t max_bytes, PeerTime now) {
    Impl&                s = *impl_;
    std::vector<uint8_t> out;
    if (s.state == State::Closed) return out;
    const auto fits = [&](size_t size) { return out.empty() || out.size() + size <= max_bytes; };
    const auto put = [&](const std::vector<uint8_t>& frame) {
        out.insert(out.end(), frame.begin(), frame.end());
        ++s.counters.frames_sent;
        s.activity_ms = now.steady_ms;
    };

    if (s.bye_out.has_value()) {
        put(framed(ByeFrame{*s.bye_out}));
        s.bye_out.reset();
        s.state = State::Closed;
        return out;
    }
    if (s.state == State::Closing) return out;
    if (s.hello_out) {
        HelloFrame hello;
        hello.protocol_versions = s.context.protocol_versions;
        hello.device_id = s.context.self_device_id;
        put(framed(hello));
        s.hello_out = false;
    }
    if (s.state != State::Open) return out;
    while (!s.ack_order.empty()) {
        const std::vector<uint8_t> frame = framed(s.acks.at(s.ack_order.front()));
        if (!fits(frame.size())) return out;
        put(frame);
        s.acks.erase(s.ack_order.front());
        s.ack_order.erase(s.ack_order.begin());
    }
    if (s.presence_out.has_value()) {
        const std::vector<uint8_t> frame = framed(*s.presence_out);
        if (!fits(frame.size())) return out;
        put(frame);
        s.presence_out.reset();
    }
    while (!s.sync_out.empty()) {
        const std::vector<uint8_t> frame = framed(s.sync_out.front());
        if (!fits(frame.size())) return out;
        put(frame);
        s.sync_out.pop_front();
    }
    while (!s.typing_out.empty()) {
        const auto                 first = s.typing_out.begin();
        const std::vector<uint8_t> frame = framed(TypingFrame{first->first, first->second});
        if (!fits(frame.size())) return out;
        put(frame);
        s.typing_out.erase(first);
    }
    for (;;) {
        FullKey              key;
        const StoredMessage* message = s.nextMessage(&key);
        if (message == nullptr) break;
        MessageFrame frame;
        frame.conversation_id = message->conversation_id;
        frame.origin_device_id = message->origin_device_id;
        frame.stream = message->stream;
        frame.seq = message->seq;
        frame.sent_at_ms = message->sent_at_ms;
        frame.text = message->text;
        const std::vector<uint8_t> bytes = framed(frame);
        if (s.window_used + bytes.size() > s.limits.window_bytes || !fits(bytes.size())) break;
        put(bytes);
        ++s.counters.messages_sent;
        s.window_used += bytes.size();
        s.unacked.push_back(Unacked{key, frame.seq, bytes.size(), now.steady_ms});
        s.raiseNext(s.conversations.at(frame.conversation_id), frame.conversation_id, {frame.origin_device_id, frame.stream}, frame.seq);
    }
    return out;
}

std::vector<PeerOutput> ChatPeer::tick(PeerTime now) {
    Impl&                   s = *impl_;
    std::vector<PeerOutput> out;
    if (s.state == State::AwaitHello) {
        if (now.steady_ms >= s.started_ms + s.limits.hello_timeout_ms) s.closeWith(out, ByeReason::Timeout);
        return out;
    }
    if (s.state != State::Open) return out;
    if (!s.unacked.empty() && now.steady_ms >= s.unacked.front().sent_ms + s.limits.ack_timeout_ms) {
        s.closeWith(out, ByeReason::Timeout);
        return out;
    }
    for (auto& [id, typing] : s.local_typing) {
        if (typing.sent_true && now.steady_ms >= typing.last_call_ms + s.limits.typing_local_idle_ms) {
            typing.sent_true = false;
            s.typing_out[id] = false;
        }
    }
    for (auto it = s.remote_typing.begin(); it != s.remote_typing.end();) {
        if (now.steady_ms >= it->second + s.limits.typing_expire_ms) {
            out.push_back(PeerTyping{it->first, false});
            it = s.remote_typing.erase(it);
        } else {
            ++it;
        }
    }
    const bool typing = !s.remote_typing.empty() ||
                        std::any_of(s.local_typing.begin(), s.local_typing.end(), [](const auto& item) { return item.second.sent_true; });
    if (now.steady_ms >= s.activity_ms + s.limits.idle_close_ms && s.unacked.empty() && !s.outputQueued() && !typing &&
        s.nextMessage(nullptr) == nullptr)
        s.closeWith(out, ByeReason::Idle);
    return out;
}

std::vector<PeerOutput> ChatPeer::transportClosed() {
    Impl&                   s = *impl_;
    std::vector<PeerOutput> out;
    s.state = State::Closed;
    s.bye_out.reset();
    s.finishClose(out, ByeReason::Shutdown, false, true);
    return out;
}

void ChatPeer::storeChanged() {}   // takeOutput cte uloziste pokazde znovu

void ChatPeer::setAccountDevices(std::vector<DeviceId> devices) { impl_->context.account_devices = std::move(devices); }

void ChatPeer::setContactDevices(std::map<std::string, std::vector<DeviceId>> devices) { impl_->context.contact_devices = std::move(devices); }

void ChatPeer::setShareStatus(bool share) { impl_->context.share_status = share; }

void ChatPeer::setPresence(std::optional<PresenceFrame> presence) {
    impl_->presence = presence;
    if (impl_->state == State::Open) impl_->presence_out = presence;   // nullopt: nic neposilat
}

void ChatPeer::setTyping(const ConversationId& id, bool active, PeerTime now) {
    Impl& s = *impl_;
    if (s.state != State::Open || s.conversations.count(id) == 0 || !s.context.share_status) return;
    LocalTyping& typing = s.local_typing[id];
    if (active) {
        typing.last_call_ms = now.steady_ms;
        if (!typing.sent_true || now.steady_ms >= typing.last_sent_true_ms + s.limits.typing_send_every_ms) {
            typing.sent_true = true;
            typing.last_sent_true_ms = now.steady_ms;
            s.typing_out[id] = true;
        }
    } else if (typing.sent_true) {
        typing.sent_true = false;
        s.typing_out[id] = false;
    }
}

void ChatPeer::close(ByeReason reason) {
    std::vector<PeerOutput> ignored;
    impl_->closeWith(ignored, reason);
}

ChatPeer::State ChatPeer::state() const noexcept { return impl_->state; }
bool ChatPeer::closed() const noexcept { return impl_->state == State::Closed; }

bool ChatPeer::synced() const noexcept {
    if (impl_->state != State::Open || !impl_->sync_out.empty()) return false;
    return std::all_of(impl_->conversations.begin(), impl_->conversations.end(), [](const auto& item) { return item.second.peer_synced; });
}

uint16_t ChatPeer::protocolVersion() const noexcept { return impl_->state == State::AwaitHello ? 0 : impl_->version; }
ChatPeer::Counters ChatPeer::counters() const noexcept { return impl_->counters; }
const PeerContext& ChatPeer::context() const noexcept { return impl_->context; }

}  // namespace apchat
