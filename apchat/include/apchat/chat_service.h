// @component apchat
// @purpose   Sluzba chatu nad fasadou Device: relace aplikace `chat` s vlastnimi zarizenimi uctu, synchronizace historie, fronta nedorucenych, pritomnost, udalosti frontou.
// @depends   ap_device
// @thread    any
//
// Metody smi volat libovolne vlakno. Sluzba ma vlakno planovace a jedno vlakno na relaci; do aplikace se
// nic nevola. Sluzbu zavrit (close / destruktor) DRIV nez Device. Text zprav a poznamka se nikdy nelogují.
// NENI RT-SAFE.
#pragma once

#include <apchat/chat_peer.h>
#include <apchat/contact_messages.h>
#include <apchat/contact_pairing.h>
#include <ithaca/ap/device/device.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace apchat {

// hidden: nikomu; devices: jen vlastnim zarizenim; contacts: i kontaktum (pritomnost a "pise"; docs/contacts.md kap. 8).
enum class Visibility : uint8_t { Hidden, Devices, Contacts };
const char*               visibilityName(Visibility visibility) noexcept;   // "hidden" | "devices" | "contacts"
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
struct ContactChanged      { std::string user_fp; };                         // otisk (64 hex): zaznam kontaktu se zmenil
struct PairingChanged      { bool inviter = false; };                        // dialog strany A / B ma novou fazi
struct PairingMessage      { Msg message = Msg::Busy; bool inviter = false; };   // hlaska z tabulky 3.4 (text: messageText)
struct ReplacementChanged  {};                                               // stav nahrady zarizeni na limitu
using ChatEvent = std::variant<MessageAdded, MessageDelivered, PresenceChanged, TypingChanged, PeerLinkChanged,
                               ConversationChanged, StorageFailed, EventsDropped, ContactChanged, PairingChanged, PairingMessage,
                               ReplacementChanged>;
// "message_added", "message_delivered", "presence_changed", "typing_changed", "peer_link_changed",
// "conversation_changed", "storage_failed", "events_dropped", "contact_changed", "pairing_changed", "pairing_message",
// "replacement_changed". Vlakno: libovolne, RT-SAFE.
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
    std::string                  peer_user_id;     // contact: otisk klice druheho uctu (64 hex); self: ""
    std::string                  title;            // contact: alias kontaktu; self: ""
    bool                         archived = false;
    uint64_t                     message_count = 0;
    uint64_t                     unread = 0;
    std::optional<StoredMessage> last;
};

// Stav doruceni vlastni zpravy v konverzaci contact (docs/contacts.md kap. 9): waiting = ulozena, kontakt nema zive spojeni;
// saved = ulozena a spojeni je (odesila se); delivered = prvni potvrzeni od libovolneho zarizeni kontaktu. None = self.
enum class Delivery : uint8_t { None, Waiting, Saved, Delivered };
const char* deliveryName(Delivery delivery) noexcept;   // "" | "waiting" | "saved" | "delivered"

struct HistoryEntry {
    StoredMessage         message;
    Delivery              delivery = Delivery::None;
    bool                  held = false;            // "nedorucena - poslat znovu?": proud drzen po odebrani kontaktu (resendUndelivered)
    bool                  own = false;             // origin_device_id == toto zarizeni
    std::vector<DeviceId> delivered_to;            // jen u vlastnich: ostatni zarizeni seznamu s peerHave >= seq
    uint32_t              recipients = 0;          // jen u vlastnich: pocet ostatnich zarizeni (moje + u contact zarizeni kontaktu)
};

// Kontakt v seznamu (pending_in jen po dobu dialogu strany A; do uloziste se nezapisuje).
struct ContactInfo {
    std::string  user_fp;                 // 64 hex
    std::string  user_id;
    std::string  alias;
    std::string  suggested_name;          // jmeno, ktere o sobe napsal druhy (zadal si ho sam)
    ContactState state = ContactState::PendingOut;
    bool         verified = false;
    std::string  security_code;           // 16 skupin po 4 hex; "" bez klice
    std::optional<ConversationId> conversation_id;
    bool         live = false;            // je otevrena relace chatu s nekterym zarizenim kontaktu
    bool         blocked = false;
    uint64_t     undelivered = 0;         // vlastni zpravy, ktere zadne zarizeni kontaktu neprokazalo
    bool         held = false;            // existuji drzene zpravy (resendUndelivered)
    size_t       devices = 0;
};

// Stav nahrady zarizeni na limitu zarizeni (docs/contacts.md kap. 15, bod 8).
struct ReplacementStatus {
    enum class State : uint8_t { None, PendingHere, PendingOther, Expired };
    State                   state = State::None;
    uint32_t                expires_in = 0;
    std::optional<DeviceId> replacement;                 // nahrazujici zarizeni
    std::vector<DeviceId>   originals;                   // zarizeni, ktera lze vyradit (finishReplacement)
    bool                    contacts_locked = false;     // PendingHere: kontakty jsou do dokonceni zamcene
};
const char* replacementStateName(ReplacementStatus::State state) noexcept;   // "none" | "pending_here" | "pending_other" | "expired"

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
        std::string store_directory;               // "" = <Device::status().directory>/apchat.store
        bool        memory_store = false;          // JEN TESTY
        // true: vytacet jen zarizeni uctu s roli client (zarizeni apchat); false: vsechna (testy).
        bool        client_role_only = true;
        std::string own_name;                      // jmeno, ktere o sobe sdelim kontaktum v pozvance (jen navrh); "" = "apchat"
        Language    language = Language::En;       // jazyk textu hlasek (messageText)
        // Hodiny pro casovace parovani (monotonni ms); nullptr = steady_clock. JEN TESTY.
        std::function<uint64_t()> steady_clock;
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

    // ---- Kontakty (docs/contacts.md) ----
    // Strana A. createInvitation zalozi jedine zive QR (code_text v invitation()); closeInvitation = zavreni dialogu (invite_cancel
    // nebo odmitnuti cekajici zadosti). approveInvitation: alias A povinny a codes_match musi byt true, jinak InvalidArgument.
    Status                            createInvitation();
    Status                            closeInvitation();
    InviterView                       invitation() const;
    Status                            approveInvitation(std::string_view alias, bool codes_match, bool confirm_key_change);
    Status                            rejectInvitation();
    // Strana B. enterInviteCode (kontrolni soucet je mistni), confirmInvitee (alias B povinny), cancelInvitee, invitee() = stav dialogu.
    Status                            enterInviteCode(std::string_view code);
    Status                            confirmInvitee(std::string_view alias, bool confirm_key_change);
    Status                            cancelInvitee();
    InviteeView                       invitee() const;
    std::vector<ContactInfo>          contacts() const;
    Status                            removeContact(std::string_view user_fp);   // contact_remove; nic se neoznamuje; konverzace se archivuje
    Status                            blockContact(std::string_view user_fp);
    Status                            unblockContact(std::string_view user_fp);
    Status                            setContactAlias(std::string_view user_fp, std::string_view alias);
    // Odesle zpravy drzene po odebrani kontaktu (a po opetovnem parovani); samy se neodesilaji nikdy.
    Status                            resendUndelivered(std::string_view user_fp);
    // Mistni smazani poznamek (konverzace self): jen toto zarizeni, bez znovunaplneni; ostatni zarizeni uctu zustanou.
    Status                            wipeNotes();
    // Nahrada zarizeni na limitu: stav a dokonceni (vyradi puvodni zarizeni; bez argumentu jen kdyz je jedine mozne).
    ReplacementStatus                 replacement() const;
    Status                            finishReplacement(const std::optional<DeviceId>& original);
    // Hlasky z tabulky 3.4 v jazyce Options::language.
    std::string                       messageText(Msg message) const;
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
