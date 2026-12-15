// @component apchat
// @purpose   Sluzba chatu nad fasadou Device: relace aplikace `chat` s vlastnimi zarizenimi uctu, synchronizace historie, fronta nedorucenych, pritomnost, udalosti frontou.
// @depends   apssh_device
// @thread    any
//
// Metody smi volat libovolne vlakno. Sluzba ma vlakno planovace a jedno vlakno na relaci; do aplikace se
// nic nevola. Sluzbu zavrit (close / destruktor) DRIV nez Device. Text zprav a poznamka se nikdy nelogují.
// NENI RT-SAFE.
#pragma once

#include <apchat/chat_peer.h>
#include <ithaca/apssh/device/device.h>

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace apchat {

enum class Visibility : uint8_t { Hidden, Devices };
const char*               visibilityName(Visibility visibility) noexcept;   // "hidden" | "devices"
std::optional<Visibility> parseVisibility(std::string_view name) noexcept;

// ---- Udalosti ----
struct MessageAdded        { StoredMessage message; bool own = false; };
struct MessageDelivered    { ConversationId conversation_id{}; DeviceId device_id{}; StreamId stream{}; uint64_t through_seq = 0; };   // jen moje zpravy
struct PresenceChanged     { DeviceId device_id{}; };
struct TypingChanged       { ConversationId conversation_id{}; DeviceId device_id{}; bool active = false; };
struct PeerLinkChanged     { DeviceId device_id{}; bool live = false; std::string path; };
struct ConversationChanged { ConversationId conversation_id{}; };            // nova, neprectene, archivace
struct StorageFailed       { std::string what; std::string detail; };        // what: "key" | "state" | "segment"
struct EventsDropped       { uint64_t count = 0; };
using ChatEvent = std::variant<MessageAdded, MessageDelivered, PresenceChanged, TypingChanged, PeerLinkChanged,
                               ConversationChanged, StorageFailed, EventsDropped>;
// "message_added", "message_delivered", "presence_changed", "typing_changed", "peer_link_changed",
// "conversation_changed", "storage_failed", "events_dropped". Vlakno: libovolne, RT-SAFE.
const char* chatEventName(const ChatEvent& event) noexcept;

struct ChatSettings {
    bool          enabled = false;
    bool          store_open = false;              // slozka existuje a je otevrena
    Visibility    visibility = Visibility::Devices;
    PresenceState state = PresenceState::Available;
    std::string   note;
    uint64_t      changed_at = 0;
};

struct ConversationInfo {
    ConversationId               conversation_id{};
    ConversationKind             kind = ConversationKind::Self;
    std::string                  peer_user_id;     // contact: druhy ucet; self: ""
    std::string                  title;            // contact: jmeno kontaktu (az budou kontakty); self: ""
    bool                         archived = false;
    uint64_t                     message_count = 0;
    uint64_t                     unread = 0;
    std::optional<StoredMessage> last;
};

struct HistoryEntry {
    StoredMessage         message;
    bool                  own = false;             // origin_device_id == toto zarizeni
    std::vector<DeviceId> delivered_to;            // jen u vlastnich: ostatni zarizeni seznamu s peerHave >= seq
    uint32_t              recipients = 0;          // jen u vlastnich: pocet ostatnich zarizeni (moje + u contact zarizeni kontaktu)
};

struct PeerInfo {
    DeviceId                     device_id{};
    std::string                  user_id;          // ucet zarizeni (zatim vzdy muj)
    std::string                  name;
    bool                         status_known = false, online = false;
    bool                         live = false;
    std::string                  path;             // "" bez relace
    std::optional<PresenceState> state;            // nullopt = nevime
    std::string                  note;
    uint64_t                     changed_at = 0;
    uint64_t                     pending = 0;      // moje zpravy ve sdilenych konverzacich, ktere P neprokazalo
};

class ChatService {
public:
    struct Options {
        int         idle_close_ms = 120000;
        int         poll_ms = 3000;
        int         connect_timeout_ms = 30000;    // connectTo + waitOpen
        int         retry_first_ms = 5000;
        int         retry_max_ms = 300000;
        size_t      max_sessions = 16;
        size_t      max_queued_events = 10000;
        std::string store_directory;               // "" = <Device::status().directory>/apssh.chat
        bool        memory_store = false;          // JEN TESTY
        // true: vytacet jen zarizeni uctu s roli client (zarizeni apchat); false: vsechna (testy).
        bool        client_role_only = true;
    };

    // Otevre uloziste, jen kdyz slozka existuje (nezaklada ji). Chyby: Io, Unsupported, Busy (slozku uz ma
    // otevrenou jina sluzba - v tomto i jinem procesu; zamek <slozka>.lock). Nic nespousti.
    // `device` musi sluzbu prezit; po close() sluzba na zarizeni nesahne.
    static Result<std::unique_ptr<ChatService>> open(device::Device& device, Options options);
    // close() a pocka, az skonci vsechna volani z jinych vlaken (napr. waitEvents). Nove volani po
    // zacatku destrukce je chyba volajiciho.
    ~ChatService();
    ChatService(const ChatService&) = delete;
    ChatService& operator=(const ChatService&) = delete;

    void start();
    void close();

    ChatSettings settings() const;
    Status setEnabled(bool enabled);               // true: zalozi slozku (Io); false: bye disabled vsem relacim
    Status setVisibility(Visibility visibility);   // InvalidArgument: slozka neni (chat nikdy nezapnut)
    Status setPresence(PresenceState state, std::string_view note);   // InvalidArgument: poznamka, slozka neni

    // IncomingSession s application == kApplication -> accept() a true.
    // OperationFailed{"connect"} s application == "chat" (vytaceni sluzby) -> true; selhani vlastnich
    // connect / exec aplikace ke stejnemu zarizeni se nespolknou. Connected, ConnectionChanged, DevicesChanged -> wake() a false. Ostatni -> false.
    bool   handleDeviceEvent(const device::Event& event);
    // Prijme a obslouzi prichozi relaci. Nenecha relaci viset:
    //  - neni start() nebo close() probehl: rejectIncoming, log not_started, vrati Io;
    //  - max_sessions: rejectIncoming, log limit, vrati Busy;
    //  - acceptIncoming selze (NotFound = vyprsela): vrati jeho chybu;
    //  - waitOpen selze: vlakno relace skonci, bez prodlevy a bez udalosti.
    Status accept(const control::Id16& session_id);
    void   wake();

    std::vector<ConversationInfo>     conversations() const;
    // limit 1..500 (InvalidArgument), NotFound = konverzace neni.
    Result<std::vector<HistoryEntry>> history(const ConversationId& id, size_t limit, const std::optional<MessagePosition>& before) const;
    // Chyby: InvalidArgument (chat vypnuty, text, archivovana), NotFound (konverzace), Busy "quota", Io (zprava NENI ulozena).
    Result<StoredMessage>             send(const ConversationId& id, std::string_view text);
    Status                            markRead(const ConversationId& id);
    // Smaze mistni kopii konverzace a uvolni misto (kvoty). Otevrene relace skonci a zacnou znovu: zpravy
    // autoru z aktualniho seznamu se znovu stahnou z ostatnich zarizeni, zpravy odvolanych zarizeni ne.
    // Chyby: NotFound, Io, InvalidArgument (chat nikdy nezapnut).
    Status                            deleteConversation(const ConversationId& id);
    Status                            setTyping(const ConversationId& id, bool active);
    std::vector<PeerInfo>             peers() const;

    // Udalosti v poradi vzniku; ceka nejdele timeout_ms (0 = neceka, < 0 = bez meze). Kazda udalost dojde
    // prave jednomu volajicimu. Po close() vyda zbytek fronty, pak vraci Io "the chat service is closed".
    Result<std::vector<ChatEvent>> waitEvents(int timeout_ms);

private:
    struct Impl;
    explicit ChatService(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat
