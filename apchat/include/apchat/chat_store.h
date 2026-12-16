// @component apchat
// @purpose   Uloziste chatu: sifrovane segmenty historie a stav ve slozce profilu (nebo jen v pameti), souvisle rady proudu, dvoufazovy zapis, razeni, precteni a odlozeni poskozene slozky.
// @depends   crypto
// @thread    worker
//
// Neni vlaknove bezpecne: ChatService ho vola jen pod svym zamkem. append() zpravu jen pripravi,
// commit() ji trvale zapise; mezi nimi se nesmi pustit zamek. Pamet nikdy netvrdi vic, nez je na
// disku: have(), haveAll(), history(), count() a unread() vidi jen zapsane zpravy.
// Format: docs/protocols/apssh-chat.md (kap. "Uloziste").
#pragma once

#include <apchat/chat_frames.h>
#include <apchat/contact_model.h>
#include <ithaca/crypto/secret_bytes.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace apchat {

inline constexpr const char* kStoreFolder        = "apchat.store";
inline constexpr const char* kStoreLockSuffix    = ".lock";          // <profil>/apchat.store.lock: jedna sluzba na slozku
// Segment: zapisuje se cely pri kazdem commit, proto maly (nacteni starsich, vetsich segmentu funguje dal).
inline constexpr size_t      kSegmentRecords     = 64;
inline constexpr size_t      kSegmentTextBytes   = 65536;
// Kvoty podle autora a konverzace: jedno (treba napadene) zarizeni nezablokuje ostatni.
inline constexpr size_t      kMaxStreamsPerAuthor = 128;
inline constexpr uint64_t    kAuthorTextQuota    = 16ull << 20;     // bajty textu jednoho autora v konverzaci
inline constexpr uint64_t    kAuthorRecordQuota  = 65536;           // zprav jednoho autora v konverzaci
// Celkove meze (pamet: historie se drzi cela v pameti).
inline constexpr uint64_t    kStoreQuota         = 256ull << 20;    // bajty textu celkem
inline constexpr uint64_t    kStoreRecordQuota   = 524288;          // zprav celkem
inline constexpr size_t      kMaxPeerEntries     = 262144;          // zaznamu "co ma protejsek" ve stavu
// Kvota na UCET kontaktu v konverzaci contact (soucet vsech jeho zarizeni; docs/contacts.md kap. 11): kontakt s mnoha
// zarizenimi nezaplni uloziste. Pocita se z autoru, kteri nejsou mezi vlastnimi zarizenimi (setOwnDevices).
inline constexpr uint64_t    kContactAccountTextQuota   = 32ull << 20;
inline constexpr uint64_t    kContactAccountRecordQuota = 131072;

struct StoredMessage {
    ConversationId conversation_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       seq = 0;
    uint64_t       sent_at_ms = 0;
    uint64_t       received_at_ms = 0;
    uint64_t       arrival = 0;   // misto v poradi prijmu v konverzaci (1, 2, ...); prideli append()
    std::string    text;
    bool operator==(const StoredMessage&) const = default;
};

// Poloha v historii; stejne poradi na vsech zarizenich.
struct MessagePosition {
    uint64_t sent_at_ms = 0;
    DeviceId origin_device_id{};
    StreamId stream{};
    uint64_t seq = 0;
    auto operator<=>(const MessagePosition&) const = default;
};
MessagePosition positionOf(const StoredMessage& message) noexcept;

struct ConversationMeta {
    ConversationId        conversation_id{};
    ConversationKind      kind = ConversationKind::Self;
    std::vector<std::string> members;   // contact: oba user_id serazene; self: prazdne
    bool operator==(const ConversationMeta&) const = default;
};

struct StoredSettings {
    bool          enabled = false;
    bool          hidden = false;    // false = viditelnost "devices" (nebo "contacts"), true = "hidden"
    PresenceState state = PresenceState::Available;
    std::string   note;
    uint64_t      changed_at = 0;    // s
    bool          contacts_visible = false;   // viditelnost "contacts": pritomnost a "pise" vidi i kontakty (jen kdyz !hidden)
    bool operator==(const StoredSettings&) const = default;
};

struct CommitResult {
    std::vector<StoredMessage> committed;   // trvale zapsane, v poradi pripravy
    Status                     status;      // chyba = zbytek byl vracen z pameti
};

struct OpenReport {
    bool        quarantined = false;
    std::string quarantined_to;   // jmeno odlozene slozky (bez cesty)
    std::string part;             // "key" | "state" | "segment"
    std::string reason;           // "format" | "verification"
    std::string detail;           // anglicky, s cestou souboru, bez obsahu
};

// Klice (sul prazdna, HKDF-SHA256). Chyba: Internal.
Result<crypto::SecretBytes> deriveConversationKey(ByteView master, const ConversationId& id);
Result<crypto::SecretBytes> deriveStateKey(ByteView master);

class ChatStore {
public:
    struct Options {
        std::string directory;     // slozka apchat.store (cesta UTF-8)
        bool        create = false;   // chybi-li slozka: true = zalozit, false = NotFound
        bool        memory = false;   // JEN TESTY: nic na disk, directory se ignoruje
    };
    static bool exists(const std::string& directory);
    // Nacte nebo zalozi klic, stav a segmenty. Chyby: NotFound (slozka neni a create = false), Io (vcetne
    // neuspesneho odlozeni), Unsupported (novejsi format; slozka se nemeni). Poskozena slozka se odlozi
    // stranou a zalozi se nova - viz report().
    static Result<std::unique_ptr<ChatStore>> open(const Options& options);
    ~ChatStore();
    ChatStore(const ChatStore&) = delete;
    ChatStore& operator=(const ChatStore&) = delete;

    const OpenReport& report() const noexcept;

    // ---- proud ----
    StreamId ownStream() const noexcept;
    Status   rotateOwnStream();   // novy nahodny proud; stav zapise hned

    // ---- konverzace ----
    Status                          ensureConversation(const ConversationMeta& meta);   // nova: zapise stav. InvalidArgument: jiny druh / clenove
    // Smaze konverzaci i jeji segmenty a co o ni vi protejsky (uvolni misto). Stav zapise hned.
    // NotFound: konverzace neni; Io: stav nejde zapsat (konverzace pak zustava).
    Status                          deleteConversation(const ConversationId& id);
    std::vector<ConversationMeta>   conversations() const;
    std::optional<ConversationMeta> conversation(const ConversationId& id) const;

    // ---- zpravy ----
    uint64_t               have(const ConversationId& id, const DeviceId& origin, const StreamId& stream) const;
    std::vector<StreamSeq> haveAll(const ConversationId& id) const;   // serazene, jen seq > 0
    // Pripravi zpravu (vyplni arrival). true = nova, false = duplicita (seq <= have vcetne pripravenych).
    // Chyba: InvalidArgument (seq > have + 1, neznama konverzace, prazdny text), Busy "quota" (proudy autora,
    // kvoty autora a celkove).
    Result<bool>           append(StoredMessage message);
    // Zapise pripravene zpravy (segmenty vzestupne). Co se nezapsalo, vrati z pameti.
    CommitResult           commit();
    // Zprava, ktera uz je zapsana (nebo pripravena v teze davce), jinak nullptr. Ukazatel plati do dalsiho append/commit.
    const StoredMessage*   find(const ConversationId& id, const DeviceId& origin, const StreamId& stream, uint64_t seq) const;
    // Nejvys `limit` zprav pred `before` (nullopt = od konce), vracene vzestupne podle MessagePosition.
    std::vector<StoredMessage>   history(const ConversationId& id, size_t limit, const std::optional<MessagePosition>& before) const;
    uint64_t                     count(const ConversationId& id) const;
    std::optional<StoredMessage> last(const ConversationId& id) const;   // podle MessagePosition
    // sent_at_ms posledni zapsane zpravy proudu (0 = zadna).
    uint64_t                     lastSentAt(const ConversationId& id, const DeviceId& origin, const StreamId& stream) const;

    // ---- precteni ----
    uint64_t unread(const ConversationId& id, const DeviceId& self) const;
    Status   markRead(const ConversationId& id);   // zapise stav, zmenil-li se

    // ---- co maji protejsky ----
    uint64_t peerHave(const DeviceId& peer, const ConversationId& id, const DeviceId& origin, const StreamId& stream) const;
    // Jen roste. Zapise se jen pro proud, ktery mam (have > 0), a nejvys do mého have: protejsek nemuze
    // tvrdit vic, nez existuje, a stav neroste o cizi proudy. Nad kMaxPeerEntries se nove zaznamy nepridavaji.
    void     setPeerHave(const DeviceId& peer, const ConversationId& id, const DeviceId& origin, const StreamId& stream, uint64_t seq);

    // ---- kontakty (docs/contacts.md kap. 2, 9) ----
    // Registr kontaktu a znacky blokace; setContactData zapise stav hned (selhani nic nezmeni). InvalidArgument: tvar zaznamu.
    ContactData contactData() const;
    Status      setContactData(ContactData data);
    // Vlastni proudy konverzace, ktere se samy neposilaji (zpravy z doby odpojeni kontaktu, kap. 10): drzene proudy
    // zustanou ulozene a odeslou se az po releaseHeld (resend_undelivered). NotFound: konverzace neni.
    Status                 holdStream(const ConversationId& id, const StreamId& stream);
    Status                 releaseHeld(const ConversationId& id);
    std::vector<StreamId>  heldStreams(const ConversationId& id) const;
    bool                   isHeld(const ConversationId& id, const StreamId& stream) const;
    // Zarizeni mého uctu (pro kvotu na ucet kontaktu); neuklada se.
    void                   setOwnDevices(std::vector<DeviceId> devices);
    // JEN TESTY: mensi kvota na ucet kontaktu.
    void                   setContactAccountQuotaForTest(uint64_t text_bytes, uint64_t records) noexcept;

    // ---- nastaveni a stav ----
    StoredSettings settings() const;
    Status         setSettings(const StoredSettings& settings);   // zapise stav hned
    Status         flushState();                                  // je-li zmeneny
    bool           stateDirty() const noexcept;

    // JEN TESTY: kazdy dalsi zapis na disk (i v pameti) selze s Io.
    void setWriteFailureForTest(bool fail) noexcept;

private:
    struct Impl;
    explicit ChatStore(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat
