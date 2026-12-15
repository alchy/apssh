// @component apchat
// @purpose   Sluzba chatu: planovac odchozich relaci a prodlev, vlakno na relaci (Session <-> ChatPeer), odeslani a cteni historie, pritomnost, fronta udalosti a log.
// @depends   util, io, ap_codec, ap_events
// @thread    any
#include <apchat/chat_service.h>

#include <ithaca/ap/codec/text.h>
#include <apchat/chat_log.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/utf8_path.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace apchat {
namespace {


constexpr uint64_t kPresenceDialMs = 60000;
constexpr uint64_t kRotateEveryMs = 3600000;        // vymena proudu na popud protejsku nejvys jednou za hodinu
constexpr uint64_t kFutureSkewMs = 86400000;         // posledni vlastni zprava vic nez den v budoucnosti: novy proud
constexpr size_t   kSessionsPerPeer = 2;             // soucasnych relaci s jednim zarizenim (obe strany vytoci)
constexpr uint64_t kStateFlushMs = 1000;
constexpr uint64_t kMinute = 60000;
constexpr size_t   kSessionChunk = 65536;
// Protejsek, ktery na vytoceni chatu opakovane neodpovi (relace se neotevre - napr. apssh s roli client
// chat odmitne a relay nohu po case zavre), neni chatem: nevytacet ho, nepocitat do prijemcu, okno ho
// neukazuje jako zarizeni chatu. Znovu se zkusi az po hodine, nebo hned, kdyz sam otevre relaci chatu.
constexpr uint32_t kUnansweredLimit = 2;
constexpr uint64_t kNonChatRetryMs = 60 * kMinute;

uint64_t steadyMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

uint64_t wallMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

PeerTime nowTime() { return PeerTime{steadyMs(), wallMs()}; }

Error closedError() { return makeError(ErrorCode::Io, "the chat service is closed"); }

}  // namespace

const char* visibilityName(Visibility visibility) noexcept { return visibility == Visibility::Hidden ? "hidden" : "devices"; }

std::optional<Visibility> parseVisibility(std::string_view name) noexcept {
    if (name == "hidden") return Visibility::Hidden;
    if (name == "devices") return Visibility::Devices;
    return std::nullopt;
}

const char* chatEventName(const ChatEvent& event) noexcept {
    static constexpr const char* kNames[] = {"message_added",     "message_delivered", "presence_changed", "typing_changed",
                                             "peer_link_changed", "conversation_changed", "storage_failed", "events_dropped"};
    return kNames[event.index()];
}

struct ChatService::Impl {
    // Jedna relace (odchozi i prichozi). Vlakno relace drzi vlastni shared_ptr.
    struct Entry {
        DeviceId                         peer_id{};
        bool                             outgoing = false;
        std::shared_ptr<device::Session> session;    // po connectTo / acceptIncoming
        std::unique_ptr<ChatPeer>        peer;       // po waitOpen (pod zamkem)
        std::unique_ptr<ChatStore>       dummy;      // vypnuty chat bez slozky: prazdne uloziste v pameti
        bool                             live = false;
        bool                             finished = false;
        std::string                      path;
        ByeReason                        reason = ByeReason::Shutdown;
        bool                             by_peer = false;
        bool                             network = false;
        bool                             opened = false;
        std::thread                      thread;
    };

    // Co sluzba vi o zarizeni uctu v tomto behu.
    struct PeerRuntime {
        std::optional<PresenceFrame> presence;
        bool                         online = false;
        bool                         synced = false;      // uplna sync od posledniho prechodu do online
        uint64_t                     retry_at = 0;        // steady ms
        uint64_t                     backoff_ms = 0;      // posledni zdvojovana prodleva
        uint64_t                     presence_dial_ms = 0;
        uint64_t                     presence_seen = 0;   // verze me pritomnosti, kterou P dostal
        uint32_t                     unanswered = 0;      // vytoceni za sebou bez otevrene relace
        uint64_t                     non_chat_until = 0;  // steady ms; do te doby to neni protejsek chatu
    };

    device::Device& device;
    Options         options;
    log::Logger*    logger = nullptr;
    std::string     directory;   // slozka apchat.store
    std::unique_ptr<io::FileLock> folder_lock;   // jedna sluzba na slozku

    // Volani verejnych metod prave probihajici (destruktor na ne pocka).
    std::mutex              calls_mutex;
    std::condition_variable calls_done;
    size_t                  calls = 0;

    mutable std::mutex              mutex;
    std::condition_variable         events_changed;
    std::condition_variable         scheduler_wake;
    std::unique_ptr<ChatStore>      store;
    DeviceId                        self_id{};
    std::string                     user_id;
    std::vector<device::DeviceRecord> devices;
    std::map<uint64_t, std::shared_ptr<Entry>> sessions;
    uint64_t                        next_entry = 1;
    std::map<DeviceId, PeerRuntime> runtime;
    uint64_t                        last_rotation_ms = 0;
    bool                            rotated_once = false;
    std::deque<ChatEvent>           queue;
    uint64_t                        dropped = 0;
    uint64_t                        presence_version = 1;
    uint64_t                        last_flush = 0;
    bool                            started = false;
    bool                            closed = false;
    bool                            woken = false;
    std::thread                     scheduler;

    Impl(device::Device& d, Options o) : device(d), options(std::move(o)), logger(d.logger()) {}

    // ---- pod zamkem ----

    void push(ChatEvent event) {
        if (queue.size() >= options.max_queued_events) {
            queue.pop_front();
            ++dropped;
        }
        queue.push_back(std::move(event));
        events_changed.notify_all();
    }

    void log(LogEvent event, std::initializer_list<LogField> fields) { writeLog(logger, event, fields); }

    void storeFailed(const std::string& part, const std::string& reason, bool quarantined, const std::string& detail) {
        log(LogEvent::StoreFailed, {{"part", part}, {"reason", reason}, {"quarantined", quarantined}});
        push(StorageFailed{part, detail});
    }

    bool enabled() const { return store != nullptr && store->settings().enabled; }

    std::vector<DeviceId> accountIds() const {
        std::vector<DeviceId> ids;
        for (const device::DeviceRecord& record : devices) ids.push_back(record.device_id);
        if (std::find(ids.begin(), ids.end(), self_id) == ids.end()) ids.push_back(self_id);
        std::sort(ids.begin(), ids.end());
        return ids;
    }

    const device::DeviceRecord* record(const DeviceId& id) const {
        for (const device::DeviceRecord& item : devices) {
            if (item.device_id == id) return &item;
        }
        return nullptr;
    }

    std::optional<ConversationId> selfConversation() const {
        if (user_id.empty()) return std::nullopt;
        Result<ConversationId> id = selfConversationId(user_id);
        if (!id.ok()) return std::nullopt;
        return id.value();
    }

    // Sdilene konverzace s vlastnim zarizenim P: self (ma-li ucet) a vsechny konverzace s kontakty, ktere
    // nejsou archivovane - vlastni zarizeni maji celou historii. (Zarizeni kontaktu sdili jen nasi
    // konverzaci; kontakty zatim nejsou: docs/contacts.md.)
    std::vector<ConversationMeta> sharedWith(const DeviceId& peer) const {
        std::vector<ConversationMeta> shared;
        if (record(peer) == nullptr) return shared;
        if (std::optional<ConversationId> own = selfConversation()) shared.push_back({*own, ConversationKind::Self, {}});
        if (store != nullptr) {
            for (const ConversationMeta& meta : store->conversations()) {
                if (meta.kind == ConversationKind::Contact && !archived(meta)) shared.push_back(meta);
            }
        }
        return shared;
    }

    // Zarizeni apchat: role client (apchat jinou roli nepouziva). Udaj je od relay a slouzi jen k vyberu,
    // komu volat - duveru nese ap obal a seznam uctu.
    bool chatDevice(const device::DeviceRecord& item) const {
        return !options.client_role_only || item.info.role == control::DeviceRole::Client;
    }

    // Protejsek chatu: zarizeni apchat, ktere na vytoceni chatu neprestalo odpovidat (kUnansweredLimit).
    bool chatPeer(const device::DeviceRecord& item, uint64_t now) const {
        if (!chatDevice(item)) return false;
        const auto found = runtime.find(item.device_id);
        return found == runtime.end() || now >= found->second.non_chat_until;
    }

    // Druhy ucet konverzace contact ("" u self).
    std::string otherUser(const ConversationMeta& meta) const {
        for (const std::string& member : meta.members) {
            if (member != user_id) return member;
        }
        return std::string();
    }

    // Archivovana: self jineho uctu; contact, ve kterem nejsem clenem. (Odebrany kontakt pozdeji tez.)
    bool archived(const ConversationMeta& meta) const {
        if (meta.kind == ConversationKind::Self) return selfConversation() != meta.conversation_id;
        return user_id.empty() || std::find(meta.members.begin(), meta.members.end(), user_id) == meta.members.end();
    }

    // Zalozi konverzace podle uctu a seznamu (jen se zapnutym chatem).
    void ensureConversations() {
        if (!enabled()) return;
        std::vector<ConversationMeta> wanted;
        if (std::optional<ConversationId> own = selfConversation()) wanted.push_back({*own, ConversationKind::Self, {}});
        for (const ConversationMeta& meta : wanted) {
            if (store->conversation(meta.conversation_id).has_value()) continue;
            Status created = store->ensureConversation(meta);
            if (created.ok()) {
                push(ConversationChanged{meta.conversation_id});
            } else {
                storeFailed("state", "io", false, created.message);
            }
        }
    }

    std::optional<PresenceFrame> ownPresence() const {
        if (store == nullptr) return std::nullopt;
        const StoredSettings settings = store->settings();
        if (settings.hidden) return std::nullopt;
        return PresenceFrame{settings.state, settings.note, settings.changed_at};
    }

    void notifyStoreChanged() {
        for (auto& [token, entry] : sessions) {
            if (entry->peer) entry->peer->storeChanged();
        }
    }

    bool sessionWith(const DeviceId& peer) const { return sessionsWith(peer) > 0; }

    size_t sessionsWith(const DeviceId& peer) const {
        return static_cast<size_t>(
            std::count_if(sessions.begin(), sessions.end(), [&](const auto& item) { return item.second->peer_id == peer && !item.second->finished; }));
    }

    uint64_t retryLater(PeerRuntime& peer, uint64_t now, uint64_t fixed_ms) {
        peer.retry_at = now + fixed_ms;
        return fixed_ms;
    }

    void retryDoubling(PeerRuntime& peer, uint64_t now) {
        peer.backoff_ms = peer.backoff_ms == 0 ? static_cast<uint64_t>(options.retry_first_ms)
                                               : std::min<uint64_t>(peer.backoff_ms * 2, static_cast<uint64_t>(options.retry_max_ms));
        peer.retry_at = now + peer.backoff_ms;
    }

    void retryAfterError(const DeviceId& id, ErrorCode code) {
        PeerRuntime&   peer = runtime[id];
        const uint64_t now = steadyMs();
        if (code == ErrorCode::Busy) {
            retryLater(peer, now, static_cast<uint64_t>(options.retry_first_ms));
        } else if (code == ErrorCode::InvalidArgument) {
            retryLater(peer, now, 60 * kMinute);
        } else {
            retryDoubling(peer, now);
        }
    }

    void retryAfterBye(const DeviceId& id, ByeReason reason, bool by_peer, bool network, uint64_t streams_refused) {
        PeerRuntime&   peer = runtime[id];
        const uint64_t now = steadyMs();
        if (network) return retryDoubling(peer, now);
        if (!by_peer) {
            // Relace skoncila, ale protejsek neco odmitl nebo stale neco nema: znovu az po prodleve, ktera
            // roste (jinak by se vytacelo hned znovu). Relace bez zbytku prodlevu nuluje.
            if (store != nullptr && (streams_refused > 0 || somethingFor(id))) return retryDoubling(peer, now);
            if (reason == ByeReason::Idle) peer.backoff_ms = 0;
            return;
        }
        switch (reason) {
            case ByeReason::Disabled:            retryLater(peer, now, 15 * kMinute); break;
            case ByeReason::Storage:             retryLater(peer, now, 5 * kMinute); break;
            case ByeReason::Invalid:
            case ByeReason::Limit:
            case ByeReason::VersionIncompatible: retryLater(peer, now, 60 * kMinute); break;
            default:                             break;
        }
    }

    // Vystupy automatu relace -> udalosti, log, otoceni proudu.
    void handleOutputs(Entry& entry, std::vector<PeerOutput>& outputs) {
        std::set<ConversationId> touched;
        for (PeerOutput& output : outputs) {
            if (const PeerOpened* opened = std::get_if<PeerOpened>(&output)) {
                entry.opened = true;
                entry.live = true;
                PeerRuntime& peer = runtime[entry.peer_id];
                peer.presence_seen = presence_version;
                log(LogEvent::SessionOpened, {{"peer_device_id", logHex(entry.peer_id)}, {"direction", entry.outgoing ? "outgoing" : "incoming"},
                                              {"protocol_version", opened->protocol_version}});
                push(PeerLinkChanged{entry.peer_id, true, entry.path});
                resolveDuplicate(entry);
            } else if (PeerStored* stored = std::get_if<PeerStored>(&output)) {
                touched.insert(stored->message.conversation_id);
                const bool own = stored->message.origin_device_id == self_id;
                push(MessageAdded{std::move(stored->message), own});
            } else if (const PeerAcked* acked = std::get_if<PeerAcked>(&output)) {
                if (acked->origin_device_id == self_id)
                    push(MessageDelivered{acked->conversation_id, entry.peer_id, acked->stream, acked->have});
            } else if (std::holds_alternative<PeerBehind>(output)) {
                rotateOwnStream();
            } else if (PeerPresence* presence = std::get_if<PeerPresence>(&output)) {
                runtime[entry.peer_id].presence = std::move(presence->presence);
                push(PresenceChanged{entry.peer_id});
            } else if (const PeerTyping* typing = std::get_if<PeerTyping>(&output)) {
                push(TypingChanged{typing->conversation_id, entry.peer_id, typing->active});
            } else if (const PeerRefused* refused = std::get_if<PeerRefused>(&output)) {
                log(LogEvent::FrameRefused, {{"peer_device_id", logHex(entry.peer_id)}, {"reason", refusalName(refused->refusal)}});
            } else if (const PeerStorage* failed = std::get_if<PeerStorage>(&output)) {
                storeFailed(failed->part, failed->reason, false, failed->detail);
            } else if (const PeerClosed* closed_output = std::get_if<PeerClosed>(&output)) {
                entry.reason = closed_output->reason;
                entry.by_peer = closed_output->by_peer;
                entry.network = closed_output->network;
            }
        }
        if (!touched.empty()) {
            notifyStoreChanged();
            for (const ConversationId& id : touched) push(ConversationChanged{id});
        }
        if (entry.peer && entry.peer->synced()) runtime[entry.peer_id].synced = true;
    }

    // Novy vlastni proud na popud protejsku: nejvys jednou za hodinu (lhajici protejsek jinak vynuti
    // stale nove proudy a zaplni jimi kvoty ostatnich).
    void rotateOwnStream() {
        if (store == nullptr) return;
        const uint64_t now = steadyMs();
        if (rotated_once && now < last_rotation_ms + kRotateEveryMs) return;
        Status rotated = store->rotateOwnStream();
        if (!rotated.ok()) return storeFailed("state", "io", false, rotated.message);
        rotated_once = true;
        last_rotation_ms = now;
    }

    // Dve otevrene relace se stejnym zarizenim: zustane ta, jejiz volajici ma mensi device_id.
    void resolveDuplicate(Entry& fresh) {
        for (auto& [token, other] : sessions) {
            if (other.get() == &fresh || other->peer_id != fresh.peer_id || !other->live || !other->peer) continue;
            const DeviceId& fresh_caller = fresh.outgoing ? self_id : fresh.peer_id;
            const DeviceId& other_caller = other->outgoing ? self_id : other->peer_id;
            Entry& loser = fresh_caller < other_caller ? *other : fresh;
            loser.reason = ByeReason::Duplicate;
            loser.peer->close(ByeReason::Duplicate);
        }
    }

    // Ma P neco, o cem nevim, ze to ma? (have > peerHave v proudu sdilene konverzace, autor smi)
    bool somethingFor(const DeviceId& peer) const {
        const std::vector<DeviceId> account = accountIds();
        for (const ConversationMeta& meta : sharedWith(peer)) {
            for (const StreamSeq& stream : store->haveAll(meta.conversation_id)) {
                if (std::find(account.begin(), account.end(), stream.origin_device_id) == account.end()) continue;
                if (stream.seq > store->peerHave(peer, meta.conversation_id, stream.origin_device_id, stream.stream)) return true;
            }
        }
        return false;
    }

    // ---- vlakna ----

    void runSession(std::shared_ptr<Entry> entry, std::optional<control::Id16> incoming);
    void runScheduler();
    void startSession(const DeviceId& peer, bool outgoing, std::shared_ptr<device::Session> session);
    void reapFinished();
};

void ChatService::Impl::startSession(const DeviceId& peer, bool outgoing, std::shared_ptr<device::Session> session) {
    auto entry = std::make_shared<Entry>();
    entry->peer_id = peer;
    entry->outgoing = outgoing;
    entry->session = std::move(session);
    sessions[next_entry++] = entry;
    entry->thread = std::thread([this, entry] { runSession(entry, std::nullopt); });
}

void ChatService::Impl::reapFinished() {
    std::vector<std::shared_ptr<Entry>> done;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (it->second->finished) {
                done.push_back(it->second);
                it = sessions.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const std::shared_ptr<Entry>& entry : done) {
        if (entry->thread.joinable()) entry->thread.join();
    }
}

void ChatService::Impl::runSession(std::shared_ptr<Entry> entry, std::optional<control::Id16>) {
    const auto finish = [&] {
        const std::lock_guard<std::mutex> lock(mutex);
        entry->finished = true;
        scheduler_wake.notify_all();
    };
    // 1. Odchozi: vytocit (bez zamku).
    if (entry->outgoing && !entry->session) {
        Result<std::unique_ptr<device::Session>> dialed = device.connectTo(entry->peer_id, kApplication, options.connect_timeout_ms);
        if (!dialed.ok()) {
            const std::lock_guard<std::mutex> lock(mutex);
            retryAfterError(entry->peer_id, dialed.error().code);
            entry->finished = true;
            scheduler_wake.notify_all();
            return;
        }
        std::shared_ptr<device::Session> dialed_session(dialed.take());
        const std::lock_guard<std::mutex> lock(mutex);
        entry->session = std::move(dialed_session);
    }
    device::Session& session = *entry->session;

    // 2. Cekat na overeni protejsku (po kouscich kvuli close()).
    const uint64_t deadline = steadyMs() + static_cast<uint64_t>(options.connect_timeout_ms);
    Status         opened = makeError(ErrorCode::Timeout, "waitOpen");
    for (;;) {
        {
            const std::lock_guard<std::mutex> lock(mutex);
            if (closed) break;
        }
        opened = session.waitOpen(200);
        if (opened.code != ErrorCode::Timeout || steadyMs() >= deadline) break;
    }
    if (!opened.ok()) {
        // Cil se k datove noze vubec nepripojil (nase mez nebo relay nohu zavrel pair_timeout): relaci
        // odmitl potichu - tak to dela apssh s roli client u aplikace chat. Ne selhani overeni klicu.
        const bool unanswered = opened.code == ErrorCode::Timeout || session.receive(0).reason == control::CloseReason::PairTimeout;
        session.close();
        const std::lock_guard<std::mutex> lock(mutex);
        if (entry->outgoing && !closed) {
            retryAfterError(entry->peer_id, ErrorCode::Io);
            // Po kUnansweredLimit takovych vytocenich za sebou to neni protejsek chatu.
            PeerRuntime& peer = runtime[entry->peer_id];
            if (!unanswered) peer.unanswered = 0;
            if (unanswered && ++peer.unanswered >= kUnansweredLimit) {
                const bool was_chat = steadyMs() >= peer.non_chat_until;
                peer.non_chat_until = steadyMs() + kNonChatRetryMs;
                peer.unanswered = 0;
                log(LogEvent::PeerNotChat, {{"peer_device_id", logHex(entry->peer_id)}});
                if (was_chat) push(PeerLinkChanged{entry->peer_id, false, ""});   // okno prepocita prijemce
            }
        }
        entry->finished = true;
        scheduler_wake.notify_all();
        return;
    }
    const DeviceId    peer_id = session.peerDeviceId();
    const std::string path = session.path();

    // 3. Automat relace.
    bool refuse_member = false;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        entry->peer_id = peer_id;
        entry->path = path;
        runtime[peer_id].unanswered = 0;        // relace chatu se otevrela: je to protejsek chatu
        runtime[peer_id].non_chat_until = 0;
        const bool member = peer_id != self_id && record(peer_id) != nullptr;
        const bool on = enabled() && !closed;
        PeerContext context;
        context.self_device_id = self_id;
        context.peer_device_id = peer_id;
        context.outgoing = entry->outgoing;
        context.account_devices = accountIds();
        context.self_user_id = user_id;
        context.enabled = on && member;
        if (context.enabled) {
            context.shared = sharedWith(peer_id);
            for (const ConversationMeta& meta : context.shared) {
                if (!store->conversation(meta.conversation_id).has_value()) (void)store->ensureConversation(meta);
            }
        }
        PeerLimits limits;
        limits.idle_close_ms = static_cast<uint64_t>(options.idle_close_ms);
        ChatStore* use = store.get();
        if (use == nullptr || !context.enabled) {
            Result<std::unique_ptr<ChatStore>> dummy = ChatStore::open({"", true, true});
            if (dummy.ok()) entry->dummy = dummy.take();
            use = entry->dummy.get();
        }
        if (use == nullptr) {
            entry->finished = true;
            scheduler_wake.notify_all();
            session.close();
            return;
        }
        entry->peer = std::make_unique<ChatPeer>(*use, context, limits, nowTime());
        if (on && !member) {
            // Protejsek neni v seznamu (nebo jsem to ja): bye invalid misto disabled.
            log(LogEvent::FrameRefused, {{"peer_device_id", logHex(peer_id)}, {"reason", refusalName(Refusal::NotMember)}});
            entry->reason = ByeReason::Invalid;
        } else if (!on) {
            entry->reason = ByeReason::Disabled;
        }
        if (context.enabled) entry->peer->setPresence(ownPresence());
        refuse_member = on && !member;
    }
    if (refuse_member) {
        Result<std::vector<uint8_t>> bye = encodeFrame(ByeFrame{ByeReason::Invalid});
        if (bye.ok()) (void)session.send(withLength(bye.value()));
        {
            const std::lock_guard<std::mutex> lock(mutex);
            (void)entry->peer->takeOutput(kSessionChunk, nowTime());   // zahodit hello
            entry->peer->close(ByeReason::Invalid);
            (void)entry->peer->takeOutput(kSessionChunk, nowTime());
        }
    }

    // 4. Cyklus relace. Stav automatu se cte jen pod zamkem (jina vlakna ho zaviraji).
    bool peer_closed = false;
    {
        const std::lock_guard<std::mutex> lock(mutex);
        peer_closed = entry->peer->closed();
    }
    while (true) {
        device::Session::Received received = peer_closed ? device::Session::Received{} : session.receive(50);
        std::vector<uint8_t>      out;
        bool                      done = false;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            const PeerTime          now = nowTime();
            std::vector<PeerOutput> outputs;
            if (closed && entry->peer->state() != ChatPeer::State::Closed) entry->peer->close(ByeReason::Shutdown);
            if (!received.data.empty()) outputs = entry->peer->receive(received.data, now);
            std::vector<PeerOutput> ticked = entry->peer->tick(now);
            outputs.insert(outputs.end(), ticked.begin(), ticked.end());
            out = entry->peer->takeOutput(kSessionChunk, now);
            if (received.closed) {
                std::vector<PeerOutput> ended = entry->peer->transportClosed();
                outputs.insert(outputs.end(), ended.begin(), ended.end());
            }
            handleOutputs(*entry, outputs);
            peer_closed = entry->peer->closed();
            done = peer_closed && out.empty();
        }
        if (!out.empty() && !session.send(out).ok()) {
            const std::lock_guard<std::mutex> lock(mutex);
            std::vector<PeerOutput> ended = entry->peer->transportClosed();
            handleOutputs(*entry, ended);
            done = true;
        }
        if (done || received.closed) break;
    }
    session.close();

    // 5. Konec: log, prodleva, udalost.
    {
        const std::lock_guard<std::mutex> lock(mutex);
        const ChatPeer::Counters counters = entry->peer->counters();
        if (entry->opened || entry->reason == ByeReason::Disabled || entry->by_peer) {
            log(LogEvent::SessionClosed, {{"peer_device_id", logHex(peer_id)}, {"reason", entry->network ? "network" : byeReasonName(entry->reason)},
                                          {"by_peer", entry->by_peer}, {"messages_sent", counters.messages_sent},
                                          {"messages_received", counters.messages_received}});
        }
        if (!closed) retryAfterBye(peer_id, entry->reason, entry->by_peer, entry->network, counters.streams_refused);
        entry->live = false;
        const bool other_live = std::any_of(sessions.begin(), sessions.end(), [&](const auto& item) {
            return item.second.get() != entry.get() && item.second->peer_id == peer_id && item.second->live;
        });
        if (!other_live) {
            // Protejsek drzi posledni stav do konce relace, pak "nevime".
            if (runtime[peer_id].presence.has_value()) {
                runtime[peer_id].presence.reset();
                push(PresenceChanged{peer_id});
            }
            if (entry->opened) push(PeerLinkChanged{peer_id, false, ""});
        }
    }
    finish();
}

void ChatService::Impl::runScheduler() {
    while (true) {
        reapFinished();
        // Stav zarizeni bez zamku.
        const device::DeviceStatus              status = device.status();
        const std::vector<device::DeviceRecord> records = device.devices();
        std::vector<DeviceId>                   dial;
        {
            std::unique_lock<std::mutex> lock(mutex);
            if (closed) return;
            self_id = status.device_id;
            user_id = status.registration == profile::RegistrationState::Registered ? status.user_id : std::string();
            devices = records;
            const uint64_t now = steadyMs();
            ensureConversations();
            const std::vector<DeviceId> account = accountIds();
            for (auto& [token, entry] : sessions) {
                if (entry->peer) entry->peer->setAccountDevices(account);
            }
            for (const device::DeviceRecord& item : devices) {
                if (item.this_device || item.device_id == self_id) continue;
                PeerRuntime& peer = runtime[item.device_id];
                const bool   online = item.status_known && item.online;
                if (online && !peer.online) {   // offline -> online: vse od zacatku
                    peer.retry_at = 0;
                    peer.backoff_ms = 0;
                    peer.synced = false;
                }
                if (!online) peer.presence.reset();
                peer.online = online;
                if (!online || !enabled() || sessionWith(item.device_id) || now < peer.retry_at) continue;
                if (!chatPeer(item, now)) continue;   // apssh chat neobslouzi: vytacet jen zarizeni apchat
                if (sessions.size() >= options.max_sessions) continue;
                const bool presence_due = ownPresence().has_value() && peer.presence_seen != presence_version &&
                                          now >= peer.presence_dial_ms + kPresenceDialMs;
                if (!peer.synced || somethingFor(item.device_id) || presence_due) {
                    if (presence_due) peer.presence_dial_ms = now;
                    dial.push_back(item.device_id);
                }
            }
            for (const DeviceId& id : dial) startSession(id, true, nullptr);
            if (store != nullptr && store->stateDirty() && now >= last_flush + kStateFlushMs) {
                last_flush = now;
                Status flushed = store->flushState();
                if (!flushed.ok()) storeFailed("state", "io", false, flushed.message);
            }
            scheduler_wake.wait_for(lock, std::chrono::milliseconds(options.poll_ms), [&] { return woken || closed; });
            woken = false;
            if (closed) return;
        }
    }
}

namespace {

// Pocita probihajici volani verejnych metod; destruktor na ne pocka.
class CallGuard {
public:
    template <typename Impl>
    explicit CallGuard(Impl& impl) : mutex_(impl.calls_mutex), done_(impl.calls_done), calls_(impl.calls) {
        const std::lock_guard<std::mutex> lock(mutex_);
        ++calls_;
    }
    ~CallGuard() {
        const std::lock_guard<std::mutex> lock(mutex_);
        --calls_;
        done_.notify_all();
    }
    CallGuard(const CallGuard&) = delete;
    CallGuard& operator=(const CallGuard&) = delete;

private:
    std::mutex&              mutex_;
    std::condition_variable& done_;
    size_t&                  calls_;
};

}  // namespace

ChatService::ChatService(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

ChatService::~ChatService() {
    close();
    std::unique_lock<std::mutex> lock(impl_->calls_mutex);
    impl_->calls_done.wait(lock, [&] { return impl_->calls == 0; });
}

Result<std::unique_ptr<ChatService>> ChatService::open(device::Device& device, Options options) {
    auto                       impl = std::make_unique<Impl>(device, std::move(options));
    const device::DeviceStatus status = device.status();
    impl->self_id = status.device_id;
    impl->user_id = status.registration == profile::RegistrationState::Registered ? status.user_id : std::string();
    impl->devices = device.devices();
    impl->directory = impl->options.store_directory.empty()
                          ? util::u8str(util::u8path(status.directory) / kStoreFolder)
                          : impl->options.store_directory;
    if (!impl->options.memory_store) {
        // Jedna sluzba na slozku: dve by si navzajem prepisovaly stav a segmenty.
        Result<std::unique_ptr<io::FileLock>> locked = io::FileLock::acquire(impl->directory + kStoreLockSuffix);
        if (!locked.ok()) {
            if (locked.error().code == ErrorCode::Busy)
                return makeError(ErrorCode::Busy, "the chat store is already open by another chat service: " + impl->directory);
            return locked.error();
        }
        impl->folder_lock = locked.take();
    }
    std::optional<OpenReport> report;
    if (impl->options.memory_store) {
        Result<std::unique_ptr<ChatStore>> store = ChatStore::open({"", true, true});
        if (!store.ok()) return store.error();
        impl->store = store.take();
    } else if (ChatStore::exists(impl->directory)) {
        Result<std::unique_ptr<ChatStore>> store = ChatStore::open({impl->directory, false, false});
        if (!store.ok()) {
            const ErrorCode code = store.error().code;
            impl->log(LogEvent::StoreFailed, {{"part", "state"}, {"reason", code == ErrorCode::Unsupported ? "unsupported" : "io"},
                                              {"quarantined", false}});
            return store.error();
        }
        impl->store = store.take();
        if (impl->store->report().quarantined) report = impl->store->report();
    }
    if (report.has_value()) impl->storeFailed(report->part, report->reason, true, "quarantined: " + report->quarantined_to);
    return std::unique_ptr<ChatService>(new ChatService(std::move(impl)));
}

void ChatService::start() {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.started || s.closed) return;
    s.started = true;
    s.ensureConversations();
    s.scheduler = std::thread([&s] { s.runScheduler(); });
}

void ChatService::close() {
    Impl& s = *impl_;
    const CallGuard guard(*impl_);
    std::vector<std::shared_ptr<Impl::Entry>> entries;
    {
        const std::lock_guard<std::mutex> lock(s.mutex);
        if (s.closed) return;
        s.closed = true;
        for (auto& [token, entry] : s.sessions) {
            if (entry->peer && entry->peer->state() != ChatPeer::State::Closed) entry->peer->close(ByeReason::Shutdown);
            entries.push_back(entry);
        }
        s.scheduler_wake.notify_all();
        s.events_changed.notify_all();
    }
    if (s.scheduler.joinable()) s.scheduler.join();
    for (const std::shared_ptr<Impl::Entry>& entry : entries) {
        if (entry->thread.joinable()) entry->thread.join();
    }
    // Vlakna spustena planovacem tesne pred zavrenim.
    std::vector<std::shared_ptr<Impl::Entry>> rest;
    {
        const std::lock_guard<std::mutex> lock(s.mutex);
        for (auto& [token, entry] : s.sessions) rest.push_back(entry);
        s.sessions.clear();
    }
    for (const std::shared_ptr<Impl::Entry>& entry : rest) {
        if (entry->thread.joinable()) entry->thread.join();
    }
    {
        // Az dobehnou soubezna volani (accept() muze byt uprostred acceptIncoming): po navratu close()
        // smi volajici zarizeni uvolnit. Jedno volani je tohle (CallGuard vyse).
        std::unique_lock<std::mutex> calls(s.calls_mutex);
        s.calls_done.wait(calls, [&s] { return s.calls <= 1; });
    }
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.store != nullptr) {
        Status flushed = s.store->flushState();
        if (!flushed.ok()) s.log(LogEvent::StoreFailed, {{"part", "state"}, {"reason", "io"}, {"quarantined", false}});
    }
    s.events_changed.notify_all();
}

ChatSettings ChatService::settings() const {
    const Impl&                       s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    ChatSettings                      result;
    if (s.store == nullptr) return result;
    const StoredSettings stored = s.store->settings();
    result.enabled = stored.enabled;
    result.store_open = true;
    result.visibility = stored.hidden ? Visibility::Hidden : Visibility::Devices;
    result.state = stored.state;
    result.note = stored.note;
    result.changed_at = stored.changed_at;
    return result;
}

Status ChatService::setEnabled(bool enabled) {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr) {
        if (!enabled) return okStatus();
        Result<std::unique_ptr<ChatStore>> store = ChatStore::open({s.directory, true, false});
        if (!store.ok()) return makeError(ErrorCode::Io, "the chat folder cannot be created: " + store.error().message);
        s.store = store.take();
    }
    StoredSettings settings = s.store->settings();
    if (settings.enabled == enabled) return okStatus();
    settings.enabled = enabled;
    Status written = s.store->setSettings(settings);
    if (!written.ok()) return written;
    if (enabled) {
        s.ensureConversations();
    } else {
        for (auto& [token, entry] : s.sessions) {
            if (entry->peer && entry->peer->state() != ChatPeer::State::Closed) {
                entry->reason = ByeReason::Disabled;
                entry->peer->close(ByeReason::Disabled);
            }
        }
    }
    s.woken = true;
    s.scheduler_wake.notify_all();
    return okStatus();
}

Status ChatService::setVisibility(Visibility visibility) {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr) return makeError(ErrorCode::InvalidArgument, "chat has never been enabled on this device");
    StoredSettings settings = s.store->settings();
    settings.hidden = visibility == Visibility::Hidden;
    Status written = s.store->setSettings(settings);
    if (!written.ok()) return written;
    ++s.presence_version;
    const std::optional<PresenceFrame> presence = s.ownPresence();
    for (auto& [token, entry] : s.sessions) {
        if (entry->peer && presence.has_value()) entry->peer->setPresence(presence);
        if (entry->peer && !presence.has_value()) entry->peer->setPresence(std::nullopt);
    }
    return okStatus();
}

Status ChatService::setPresence(PresenceState state, std::string_view note) {
    Impl& s = *impl_;
    const CallGuard guard(*impl_);
    if (note.size() > kMaxNoteBytes || !codec::isValidUtf8(note) || !isAllowedText(note, true))
        return makeError(ErrorCode::InvalidArgument, "the note must be valid UTF-8 without control characters, at most 128 bytes");
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr) return makeError(ErrorCode::InvalidArgument, "chat has never been enabled on this device");
    StoredSettings settings = s.store->settings();
    settings.state = state;
    settings.note = std::string(note);
    settings.changed_at = wallMs() / 1000;
    Status written = s.store->setSettings(settings);
    if (!written.ok()) return written;
    ++s.presence_version;
    const std::optional<PresenceFrame> presence = s.ownPresence();
    if (presence.has_value()) {
        for (auto& [token, entry] : s.sessions) {
            if (entry->peer) {
                entry->peer->setPresence(presence);
                s.runtime[entry->peer_id].presence_seen = s.presence_version;
            }
        }
    }
    s.woken = true;
    s.scheduler_wake.notify_all();
    return okStatus();
}

bool ChatService::handleDeviceEvent(const device::Event& event) {
    Impl& s = *impl_;
    const CallGuard guard(*impl_);
    if (const device::IncomingSession* incoming = std::get_if<device::IncomingSession>(&event)) {
        if (incoming->application != kApplication) return false;
        (void)accept(incoming->session_id);
        return true;
    }
    if (const device::OperationFailed* failed = std::get_if<device::OperationFailed>(&event)) {
        (void)s;
        return failed->operation == "connect" && failed->application == kApplication;
    }
    if (std::holds_alternative<device::Connected>(event) || std::holds_alternative<device::ConnectionChanged>(event) ||
        std::holds_alternative<device::DevicesChanged>(event)) {
        wake();
    }
    return false;
}

Status ChatService::accept(const control::Id16& session_id) {
    Impl&    s = *impl_;
    const CallGuard guard(*impl_);
    {
        // Po close() uz na zarizeni nesahat (smi byt uvolnene).
        const std::lock_guard<std::mutex> lock(s.mutex);
        if (s.closed) return closedError();
    }
    DeviceId from{};
    for (const device::IncomingSession& waiting : s.device.pendingIncoming()) {
        if (waiting.session_id == session_id) from = waiting.from_device_id;
    }
    std::optional<std::string> refusal;
    {
        const std::lock_guard<std::mutex> lock(s.mutex);
        if (!s.started || s.closed) {
            refusal = "not_started";
        } else {
            size_t running = 0;
            for (const auto& [token, entry] : s.sessions) running += entry->finished ? 0 : 1;
            // Jedno zarizeni nesmi obsadit vsechna mista (nejvys dve relace: kazda strana vytoci jednu).
            if (running >= s.options.max_sessions || s.sessionsWith(from) >= kSessionsPerPeer) refusal = "limit";
        }
        if (refusal.has_value()) s.log(LogEvent::SessionRefused, {{"peer_device_id", logHex(from)}, {"reason", *refusal}});
    }
    if (refusal.has_value()) {
        (void)s.device.rejectIncoming(session_id);
        return *refusal == "limit" ? makeError(ErrorCode::Busy, "too many chat sessions")
                                   : makeError(ErrorCode::Io, "the chat service is not running");
    }
    Result<std::unique_ptr<device::Session>> accepted = s.device.acceptIncoming(session_id);
    if (!accepted.ok()) return accepted.error();
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) {
        accepted.value()->close();
        return closedError();
    }
    s.startSession(from, false, std::shared_ptr<device::Session>(accepted.take()));
    return okStatus();
}

void ChatService::wake() {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    s.woken = true;
    s.scheduler_wake.notify_all();
}

std::vector<ConversationInfo> ChatService::conversations() const {
    const Impl&                       s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    std::vector<ConversationInfo>     result;
    if (s.store == nullptr) return result;
    for (const ConversationMeta& meta : s.store->conversations()) {
        ConversationInfo info;
        info.conversation_id = meta.conversation_id;
        info.kind = meta.kind;
        info.peer_user_id = s.otherUser(meta);
        info.archived = s.archived(meta);
        info.message_count = s.store->count(meta.conversation_id);
        info.unread = s.store->unread(meta.conversation_id, s.self_id);
        info.last = s.store->last(meta.conversation_id);
        result.push_back(std::move(info));
    }
    return result;
}

Result<std::vector<HistoryEntry>> ChatService::history(const ConversationId& id, size_t limit, const std::optional<MessagePosition>& before) const {
    const Impl& s = *impl_;
    const CallGuard guard(*impl_);
    if (limit < 1 || limit > 500) return makeError(ErrorCode::InvalidArgument, "limit must be 1..500");
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.store == nullptr) return makeError(ErrorCode::NotFound, "no such conversation");
    const std::optional<ConversationMeta> meta = s.store->conversation(id);
    if (!meta.has_value()) return makeError(ErrorCode::NotFound, "no such conversation");
    // Prijemci: ostatni moje zarizeni chatu (a u contact zarizeni kontaktu - zatim zadna).
    const uint64_t        now = steadyMs();
    std::vector<DeviceId> others;
    for (const device::DeviceRecord& item : s.devices) {
        if (item.device_id != s.self_id && !item.this_device && s.chatPeer(item, now)) others.push_back(item.device_id);
    }
    std::vector<HistoryEntry> result;
    for (StoredMessage& message : s.store->history(id, limit, before)) {
        HistoryEntry entry;
        entry.own = message.origin_device_id == s.self_id;
        if (entry.own) {
            entry.recipients = static_cast<uint32_t>(others.size());
            for (const DeviceId& other : others) {
                if (s.store->peerHave(other, id, message.origin_device_id, message.stream) >= message.seq) entry.delivered_to.push_back(other);
            }
        }
        entry.message = std::move(message);
        result.push_back(std::move(entry));
    }
    return result;
}

Result<StoredMessage> ChatService::send(const ConversationId& id, std::string_view text) {
    Impl& s = *impl_;
    const CallGuard guard(*impl_);
    if (!codec::isValidUtf8(text)) return makeError(ErrorCode::InvalidArgument, "the text is not valid UTF-8");
    const std::string normalized = normalizeNewlines(text);
    if (!isAllowedText(normalized, false)) return makeError(ErrorCode::InvalidArgument, "the text contains control characters");
    if (normalized.empty() || normalized.size() > kMaxTextBytes) return makeError(ErrorCode::InvalidArgument, "the text must have 1..8192 bytes");
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (!s.enabled()) return makeError(ErrorCode::InvalidArgument, "chat is off");
    const std::optional<ConversationMeta> meta = s.store->conversation(id);
    if (!meta.has_value()) return makeError(ErrorCode::NotFound, "no such conversation");
    if (s.archived(*meta)) return makeError(ErrorCode::InvalidArgument, "the conversation is archived");
    if (s.store->lastSentAt(id, s.self_id, s.store->ownStream()) > wallMs() + kFutureSkewMs) {
        // Posledni vlastni zprava ma cas daleko v budoucnosti (hodiny byly spatne): novy proud, jinak by
        // vsechny dalsi zpravy dostaly tentyz budouci cas.
        Status rotated = s.store->rotateOwnStream();
        if (!rotated.ok()) return makeError(ErrorCode::Io, "the message was not stored: " + rotated.message);
    }
    StoredMessage message;
    message.conversation_id = id;
    message.origin_device_id = s.self_id;
    message.stream = s.store->ownStream();
    message.seq = s.store->have(id, s.self_id, message.stream) + 1;
    message.sent_at_ms = std::min(std::max(wallMs(), s.store->lastSentAt(id, s.self_id, message.stream)), kMaxTimeMs);
    message.received_at_ms = message.sent_at_ms;
    message.text = normalized;
    Result<bool> appended = s.store->append(message);
    if (!appended.ok()) return appended.error();
    CommitResult committed = s.store->commit();
    if (!committed.status.ok() || committed.committed.empty()) {
        s.storeFailed("segment", "io", false, committed.status.message);
        return makeError(ErrorCode::Io, "the message was not stored: " + committed.status.message);
    }
    StoredMessage stored = committed.committed.front();
    s.push(MessageAdded{stored, true});
    s.push(ConversationChanged{id});
    s.notifyStoreChanged();
    s.woken = true;
    s.scheduler_wake.notify_all();
    return stored;
}

Status ChatService::markRead(const ConversationId& id) {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr || !s.store->conversation(id).has_value()) return makeError(ErrorCode::NotFound, "no such conversation");
    const uint64_t before = s.store->unread(id, s.self_id);
    Status         marked = s.store->markRead(id);
    if (!marked.ok()) return marked;
    if (before != 0) s.push(ConversationChanged{id});
    return okStatus();
}

Status ChatService::deleteConversation(const ConversationId& id) {
    Impl&                             s = *impl_;
    const CallGuard                   guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr) return makeError(ErrorCode::InvalidArgument, "chat has never been enabled on this device");
    if (!s.store->conversation(id).has_value()) return makeError(ErrorCode::NotFound, "no such conversation");
    // Relace drzi kurzory do konverzace: ukoncit, planovac je otevre znovu s cistou synchronizaci.
    for (auto& [token, entry] : s.sessions) {
        if (entry->peer && entry->peer->state() != ChatPeer::State::Closed) entry->peer->close(ByeReason::Shutdown);
    }
    Status deleted = s.store->deleteConversation(id);
    if (!deleted.ok()) return deleted;
    // Vlastni zpravy aktualniho proudu se od protejsku vrati jen do jineho nez aktualniho proudu (kap. 4):
    // vymenit ho hned, jinak je protejsek posle spolu se sync v jedne davce, odmitnou se a vrati se az
    // dalsi relace. Vymena na prani uzivatele nepodleha meze jednou za hodinu (ta je proti protejsku).
    if (Status rotated = s.store->rotateOwnStream(); !rotated.ok()) s.storeFailed("state", "io", false, rotated.message);
    for (auto& [device_id, peer] : s.runtime) peer.synced = false;
    s.ensureConversations();
    s.push(ConversationChanged{id});
    s.woken = true;
    s.scheduler_wake.notify_all();
    return okStatus();
}

Status ChatService::setTyping(const ConversationId& id, bool active) {
    Impl&                             s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    if (s.closed) return closedError();
    if (s.store == nullptr || !s.store->conversation(id).has_value()) return makeError(ErrorCode::NotFound, "no such conversation");
    const PeerTime now = nowTime();
    for (auto& [token, entry] : s.sessions) {
        if (entry->peer) entry->peer->setTyping(id, active, now);
    }
    return okStatus();
}

std::vector<PeerInfo> ChatService::peers() const {
    const Impl&                       s = *impl_;
    const CallGuard guard(*impl_);
    const std::lock_guard<std::mutex> lock(s.mutex);
    std::vector<PeerInfo>             result;
    const uint64_t                    now = steadyMs();
    for (const device::DeviceRecord& item : s.devices) {
        if (item.this_device || item.device_id == s.self_id || !s.chatPeer(item, now)) continue;
        PeerInfo info;
        info.device_id = item.device_id;
        info.name = item.name;
        info.user_id = s.user_id;
        info.status_known = item.status_known;
        info.online = item.online;
        for (const auto& [token, entry] : s.sessions) {
            if (entry->peer_id == item.device_id && entry->live) {
                info.live = true;
                info.path = entry->path;
            }
        }
        const auto runtime = s.runtime.find(item.device_id);
        if (runtime != s.runtime.end() && runtime->second.presence.has_value()) {
            info.state = runtime->second.presence->state;
            info.note = runtime->second.presence->note;
            info.changed_at = runtime->second.presence->changed_at;
        }
        if (s.store != nullptr) {
            for (const ConversationMeta& meta : s.sharedWith(item.device_id)) {
                for (const StreamSeq& stream : s.store->haveAll(meta.conversation_id)) {
                    if (stream.origin_device_id != s.self_id) continue;
                    const uint64_t proven = s.store->peerHave(item.device_id, meta.conversation_id, s.self_id, stream.stream);
                    if (stream.seq > proven) info.pending += stream.seq - proven;
                }
            }
        }
        result.push_back(std::move(info));
    }
    return result;
}

Result<std::vector<ChatEvent>> ChatService::waitEvents(int timeout_ms) {
    Impl&                        s = *impl_;
    const CallGuard guard(*impl_);
    std::unique_lock<std::mutex> lock(s.mutex);
    const auto                   ready = [&] { return !s.queue.empty() || s.dropped > 0 || s.closed; };
    if (timeout_ms < 0) {
        s.events_changed.wait(lock, ready);
    } else if (timeout_ms > 0) {
        s.events_changed.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready);
    }
    std::vector<ChatEvent> result;
    if (s.dropped > 0) {
        result.push_back(EventsDropped{s.dropped});
        s.dropped = 0;
    }
    while (!s.queue.empty()) {
        result.push_back(std::move(s.queue.front()));
        s.queue.pop_front();
    }
    if (result.empty() && s.closed) return closedError();
    return result;
}

}  // namespace apchat
