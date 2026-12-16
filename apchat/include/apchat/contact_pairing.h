// @component apchat
// @purpose   Parovaci automat kontaktu bez I/O: strana A (zaklada pozvanku, jmenuje a schvaluje) i strana B (zadava kod, potvrzuje, ceka), registr kontaktu s jejich stavy, odebrani a blokace; monotonni casovace s vlozenymi hodinami.
// @depends   ap_device, ap_identity, ap_secure, crypto
// @thread    worker
//
// Presne podle docs/contacts.md kap. 3 (kroky 1-6, tabulka chyb 3.4, zvlastni pripady 3.5) a rozhodnuti vlastnika (kap. 15).
// Automat nesaha na sit: vstupem jsou udalosti zarizeni (device::Event) a volani uzivatele, vystupem akce (`takeActions`,
// sluzba je provede nad Device) a poznamky pro uzivatele (`takeNotes`). Vsechny casy jsou MONOTONNI milisekundy z hodin
// volajiciho (`now_ms`); z relay prichazeji jen zbyvajici sekundy. Neni vlaknove bezpecny: volajici drzi zamek.
#pragma once

#include <apchat/contact_messages.h>
#include <apchat/contact_model.h>
#include <ithaca/ap/device/device.h>
#include <ithaca/ap/identity/contact_directory.h>
#include <ithaca/ap/identity/contact_invite.h>
#include <ithaca/ap/secure/random_source.h>

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace apchat {

// Vlastni identita pro balik pozvanky a kontroly (snimek; sluzba ho obnovuje z Device pred volanim).
struct PairingOwn {
    bool                  valid = false;           // zarizeni ma ucet
    Fingerprint           user_fp{};
    crypto::P256PublicKey user_public_key{};
    std::string           user_id;
    std::string           realm;
    std::string           name;                    // jmeno, ktere o sobe sdelim (jen navrh pro druhou stranu), 1..64 B
    std::vector<uint8_t>  signed_device_list;      // muj aktualni podepsany seznam
    std::vector<DeviceId> devices;                 // zarizeni mého uctu
    DeviceId              self_device{};
};

enum class ActionKind : uint8_t { InviteCreate, InviteCancel, InviteFetch, InviteAccept, InviteReject, InviteDone, InviteStatus, ContactRemove };
struct PairingAction {
    ActionKind            kind = ActionKind::InviteCreate;
    control::InviteHandle handle{};
    std::vector<uint8_t>  box;       // InviteCreate: box_a, InviteAccept: box_b
    std::string           user_id;   // ContactRemove
};

enum class NoteKind : uint8_t { Message, PhaseChanged, ContactChanged };
struct PairingNote {
    NoteKind    kind = NoteKind::Message;
    Msg         message = Msg::Busy;     // Message
    bool        inviter = false;         // Message, PhaseChanged: strana A (jinak B)
    Fingerprint fp{};                    // ContactChanged
};

enum class InviterPhase : uint8_t { Idle, Creating, QrShown, RequestPending, Approving, Done, Ended };
enum class InviteePhase : uint8_t { Idle, Fetching, AwaitingConfirm, Accepting, WaitingApproval, WaitingContact, Done, Ended };
const char* inviterPhaseName(InviterPhase phase) noexcept;
const char* inviteePhaseName(InviteePhase phase) noexcept;

// Pohled na dialog strany A. QrShown: code_text a expires_in; RequestPending: jmeno od B (jen navrh), kod bezpecnosti, zbyvajici
// cas na schvaleni (monotonne, s rezervou); can_approve = dialog smi nabidnout Schvalit.
struct InviterView {
    InviterPhase          phase = InviterPhase::Idle;
    std::string           code_text;            // 41 znaku ve skupinach (QR i text pod nim); jen QrShown
    uint32_t              expires_in = 0;       // zbyvajici sekundy QR
    std::string           suggested_name;       // jmeno od B (zadal si sam)
    std::string           security_code;        // 64 hex velkymi, 16 skupin po 4
    bool                  key_change = false;   // zaznam stejneho uctu s jinym klicem: schvaleni vyzaduje vyslovne potvrzeni vymeny
    Fingerprint           peer_fp{};
    uint32_t              approve_expires_in = 0;
    bool                  can_approve = false;
    std::optional<Msg>    last_message;
};

struct InviteeView {
    InviteePhase          phase = InviteePhase::Idle;
    std::string           suggested_name;       // jmeno od A (zadal si sam)
    std::string           security_code;
    bool                  key_change = false;
    Fingerprint           peer_fp{};
    uint32_t              expires_in = 0;       // WaitingApproval: odpocet podle relay (jen ukazka; B vlastni lhutu nema)
    std::optional<Msg>    last_message;
};

class ContactPairing {
public:
    struct Options {
        std::string                   label = "apchat";          // predpona klicu HKDF pozvanky (bajty shodne s kap. 3.1)
        uint64_t                      approval_reserve_ms = 2000; // rezerva zarizeni A pred lhutou relay (kap. 3.2 krok 4)
        uint64_t                      status_retry_ms = 30000;   // dalsi invite_status, kdyz relay jeste nema vysledek
        secure::RandomSource*         random = nullptr;          // nullptr = systemova
        std::function<uint64_t()>     wall_seconds;              // nullptr = system_clock
    };

    ContactPairing(identity::ContactDirectory& directory, Options options);

    // Vlastni identita (vola sluzba pri startu a po zmene seznamu zarizeni).
    void setOwn(PairingOwn own);
    // Nacte ulozeny registr: pripne aktivni kontakty (a pending_out po schvaleni relay) do registru zarizeni, obnovi pending_out
    // (dotaz invite_status) a drzeni znacek blokace. pending_in zanika (restart A po zadosti = lhuta vyprsela).
    void load(ContactData data, uint64_t now_ms);

    const ContactData& data() const noexcept { return data_; }
    bool               takeDirty() noexcept;   // registr se zmenil od posledniho volani (sluzba ho ulozi)

    // ---- strana A ----
    // Nove QR (jedine zive; predchozi QR se zrusi). Chyby: InvalidArgument (bez uctu), Busy (zadost ceka na schvaleni / jine parovani).
    Status createInvitation(uint64_t now_ms);
    // Zavreni dialogu: QR -> invite_cancel; cekajici zadost -> odmitnuti.
    Status closeInvitation(uint64_t now_ms);
    // Schvaleni: bez platneho aliasu nebo bez codes_match = InvalidArgument; po lhute Timeout (zadost zanikne); pri vymene klice
    // je nutne confirm_key_change. Vysledek az po InviteApproved od relay.
    Status approve(std::string_view alias, bool codes_match, bool confirm_key_change, uint64_t now_ms);
    Status reject(uint64_t now_ms);
    InviterView inviter(uint64_t now_ms) const;

    // ---- strana B ----
    // Kod z QR / vlozeni / opisu. Chyby: InvalidArgument (preklep: kontrolni soucet; bez uctu), Busy.
    Status enterCode(std::string_view code, uint64_t now_ms);
    // Potvrzeni dialogu "Pridat ...": alias je povinny (B jmenuje A), pri vymene klice confirm_key_change.
    Status confirmInvitation(std::string_view alias, bool confirm_key_change, uint64_t now_ms);
    Status cancelEnter();
    InviteeView invitee(uint64_t now_ms) const;

    // ---- udalosti a cas ----
    // true = udalost patrila parovani kontaktu (spotrebovana).
    bool handleEvent(const device::Event& event, uint64_t now_ms);
    void tick(uint64_t now_ms);
    // Relace s kontaktem se otevrela (peerAccount z ap obalu): pending_out po schvaleni -> active. true = zmena.
    bool onContactSession(const Fingerprint& user_fp);
    // Odeslani akce selhalo (Device vratilo chybu): vrati automat do pouzitelneho stavu.
    void onActionFailed(const PairingAction& action, const Error& error, uint64_t now_ms);

    // ---- sprava kontaktu ----
    // Odebrani: contact_remove na relay, pin pryc, zaznam removed (alias zustane). NotFound: kontakt neni.
    Status removeContact(const Fingerprint& user_fp);
    // Blokace = odebrani + znacka blokace (otisk a user_id).
    Status blockContact(const Fingerprint& user_fp);
    // Odblokovani smaze jen znacku, nic neobnovi; zaznam blocked -> removed.
    Status unblockContact(const Fingerprint& user_fp);
    Status setAlias(const Fingerprint& user_fp, std::string_view alias);
    // Novejsi seznam zarizeni kontaktu (z ContactListUpdated): ulozi se do zaznamu. true = zmena.
    bool   updateList(std::string_view user_id, const std::vector<uint8_t>& signed_device_list);
    // Klic kontaktu se zmenil (relay, obal): active -> key_changed, pin pryc.
    Status markKeyChanged(const Fingerprint& user_fp);

    // Registr vcetne pending_in z dialogu A (jen pro vypis; do uloziste se nezapisuje).
    std::vector<ContactRecord> contacts(uint64_t now_ms) const;
    // Zaznam pro otisk (i pending_in), nebo nullopt.
    std::optional<ContactRecord> contact(const Fingerprint& user_fp, uint64_t now_ms) const;

    std::vector<PairingAction> takeActions();
    std::vector<PairingNote>   takeNotes();

private:
    struct Inviter;
    struct Invitee;
    struct Candidate;

    enum class Verdict : uint8_t { Ok, Corrupt, OwnAccount, Overlap, ForeignRealm, Blocked, AlreadyContact };

    Verdict inspect(const identity::InviteBundle& bundle, Candidate& out) const;
    void    wipeInviter();
    void    wipeInvitee();
    void    say(Msg message, bool inviter);
    void    phaseChanged(bool inviter);
    void    contactChanged(const Fingerprint& fp);
    void    act(PairingAction action);
    void    dirty() noexcept { dirty_ = true; }
    void    finishInviterWith(Msg message, InviterPhase phase);
    void    finishInviteeWith(Msg message, bool restore_prior);
    bool    pinRecord(ContactRecord& record);
    void    dropPin(const ContactRecord& record);
    void    markKeyChangedFor(const std::string& user_id, const Fingerprint& except);
    void    onInviteRequested(const control::InviteRequested& request, uint64_t now_ms);
    void    onFetched(const control::InviteFetched& fetched, uint64_t now_ms);
    void    onResult(const control::InviteHandle& handle, control::InviteOutcome outcome, uint64_t now_ms);
    void    onFailed(const device::OperationFailed& failed, uint64_t now_ms);
    uint64_t wallSeconds() const;

    identity::ContactDirectory& directory_;
    Options                     options_;
    PairingOwn                  own_;
    ContactData                 data_;
    bool                        dirty_ = false;
    std::unique_ptr<Inviter>    inviter_;
    std::unique_ptr<Invitee>    invitee_;
    std::vector<PairingAction>  actions_;
    std::vector<PairingNote>    notes_;

public:
    ~ContactPairing();
};

}  // namespace apchat
