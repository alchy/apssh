// @component apchat
// @purpose   Automat jedne relace chatu bez I/O: hello a verze, sync po castech, okno a ack, odmitnute proudy, presence, typing, bye, meze a chyby protejsku.
// @depends   -
// @thread    worker
//
// Bajty ze site dostane receive(), bajty do site vyda takeOutput(), cas se predava (PeerTime).
// Uklada do ChatStore (append + commit). Neni vlaknove bezpecny: volajici drzi zamek, pod kterym je i store.
#pragma once

#include <apchat/chat_store.h>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace apchat {

struct PeerTime {
    uint64_t steady_ms = 0;   // monotonni hodiny (meze a casovace)
    uint64_t wall_ms = 0;     // system_clock (received_at_ms)
};

struct PeerContext {
    DeviceId                      self_device_id{};
    DeviceId                      peer_device_id{};   // overeny: Session::peerDeviceId() po waitOpen()
    bool                          outgoing = false;   // tato strana volala connectTo
    // Muj ucet jako clen konverzace: u konverzace contact otisk meho uzivatelskeho klice (64 hex), jinak user_id; "" = bez uctu.
    std::string                   self_user_id;
    std::vector<ConversationMeta> shared;             // vlastni zarizeni: self (ma-li ucet) a vsechny contact; kontakt: jen nase contact
    std::vector<DeviceId>         account_devices;    // aktualni seznam uctu (vcetne self)
    // Overene seznamy zarizeni kontaktu (otisk klice v hex -> zarizeni); autori zprav v contact konverzaci smi byt
    // jen z meho seznamu nebo ze seznamu druheho clena (docs/contacts.md).
    std::map<std::string, std::vector<DeviceId>> contact_devices;
    std::vector<uint16_t>         protocol_versions{kProtocolVersion};
    bool                          enabled = true;     // false: prvni vystup je bye disabled
    // Pritomnost a "pise" se posilaji jen kdyz to viditelnost dovoluje: vlastnim zarizenim vzdy (kdyz neni hidden), kontaktum jen pri
    // viditelnosti "contacts". false = setTyping nic neposila.
    bool                          share_status = true;
};

struct PeerLimits {
    size_t   window_bytes = 262144;
    size_t   burst_frames = 400;
    size_t   frames_per_second = 100;
    uint64_t hello_timeout_ms = 10000;
    uint64_t idle_close_ms = 120000;
    uint64_t ack_timeout_ms = 60000;
    uint64_t typing_send_every_ms = 3000;
    uint64_t typing_local_idle_ms = 5000;
    uint64_t typing_expire_ms = 6000;
    size_t   max_sync_entries = 8192;   // polozek have v sync jedne konverzace za relaci (vic = bye invalid have_order)
};

struct PeerOpened   { uint16_t protocol_version = 0; };
struct PeerStored   { StoredMessage message; };   // nova zprava trvale zapsana
struct PeerAcked    { ConversationId conversation_id{}; DeviceId origin_device_id{}; StreamId stream{}; uint64_t have = 0; };   // peerHave vzrostl
// Protejsek tvrdi, ze ma z meho aktualniho proudu vic nez ja (sync), nebo mi do nej posila zpravy.
struct PeerBehind   { ConversationId conversation_id{}; };
struct PeerPresence { PresenceFrame presence; };
struct PeerTyping   { ConversationId conversation_id{}; bool active = false; };
struct PeerRefused  { Refusal refusal = Refusal::Field; };   // pred PeerClosed
struct PeerStorage  { std::string part; std::string reason; std::string detail; };   // zapis selhal / kvota (pred PeerClosed)
struct PeerClosed   { ByeReason reason = ByeReason::Shutdown; bool by_peer = false; bool network = false; };
using PeerOutput = std::variant<PeerOpened, PeerStored, PeerAcked, PeerBehind, PeerPresence, PeerTyping, PeerRefused, PeerStorage, PeerClosed>;

class ChatPeer {
public:
    enum class State : uint8_t { AwaitHello, Open, Closing, Closed };
    struct Counters {
        uint64_t frames_sent = 0, frames_received = 0, messages_sent = 0, messages_received = 0, messages_ignored = 0;
        uint64_t streams_refused = 0;   // proudy, ktere protejsek v teto relaci odmitl (ack s have < received)
    };

    // Do vystupu zaradi hello (nebo bye disabled). `store` musi automat prezit.
    ChatPeer(ChatStore& store, PeerContext context, PeerLimits limits, PeerTime now);
    ~ChatPeer();
    ChatPeer(const ChatPeer&) = delete;
    ChatPeer& operator=(const ChatPeer&) = delete;

    // Bajty od protejsku (libovolne delene) = jedna davka: append..., commit, ack.
    std::vector<PeerOutput> receive(ByteView data, PeerTime now);
    // Dalsi bajty k odeslani (cele ramce s delkou), nejvys max_bytes (aspon jeden ramec, je-li co).
    // Poradi: bye > hello > ack > presence > sync > typing > message (okno). Prazdne = nic.
    std::vector<uint8_t>    takeOutput(size_t max_bytes, PeerTime now);
    // Casovace: mez hello, mez ack, necinnost, typing. Vraci i vystupy z close().
    std::vector<PeerOutput> tick(PeerTime now);
    // Relace skoncila bez bye.
    std::vector<PeerOutput> transportClosed();

    void storeChanged();
    void setAccountDevices(std::vector<DeviceId> devices);
    void setContactDevices(std::map<std::string, std::vector<DeviceId>> devices);   // aktualni seznamy kontaktu (po zmene seznamu)
    void setShareStatus(bool share);
    void setPresence(std::optional<PresenceFrame> presence);   // nullopt = skryty: nic neposilat
    void setTyping(const ConversationId& id, bool active, PeerTime now);
    void close(ByeReason reason);                             // zaradi bye; stav Closing

    State              state() const noexcept;
    bool               closed() const noexcept;               // Closed a vystup prazdny
    bool               synced() const noexcept;               // vsechny sdilene konverzace maji uplnou sync protejsku
    uint16_t           protocolVersion() const noexcept;      // 0 pred Open
    Counters           counters() const noexcept;
    const PeerContext& context() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat
