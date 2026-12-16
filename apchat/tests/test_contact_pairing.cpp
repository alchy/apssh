// @component apchat-tests
// @purpose   Parovaci automat kontaktu: obe strany s pametovym relay, schvaleni (alias + codes_match), monotonni casovace s rezervou, zvlastni pripady 3.5, odebrani, blokace, obnova po restartu.
// @depends   apchat, ap_identity, crypto
// @thread    test
#include <apchat/contact_pairing.h>

#include <doctest.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/ap/secure/signatures.h>
#include <ithaca/crypto/software_device_keys.h>
#include <ithaca/crypto/p256.h>

#include <algorithm>
#include <map>
#include <memory>

namespace chat = apchat;
namespace device = ithaca::ap::device;
namespace control = ithaca::ap::control;
namespace identity = ithaca::ap::identity;
namespace secure = ithaca::ap::secure;
namespace crypto = ithaca::crypto;

namespace {

// Ucet pro zkousku: uzivatelsky klic, jedno zarizeni, podepsany seznam, adresar kontaktu a automat.
struct Account {
    std::string                                 user_id;
    std::string                                 realm = "apchat";
    crypto::P256KeyPair                         user;
    std::unique_ptr<crypto::SoftwareDeviceKeys> device_keys;
    identity::SignedListResult                  list;
    std::unique_ptr<identity::ContactDirectory> directory = std::make_unique<identity::ContactDirectory>();
    std::unique_ptr<chat::ContactPairing>       engine;
    chat::PairingOwn                            own;
    chat::Fingerprint                           fp{};

    // seed: odlisuje ucty; user_seed 0 = klic podle seed, jiny = jiny klic pro stejny user_id (zmena klice).
    Account(uint8_t seed, std::string realm_name = "apchat", uint8_t key_seed = 0, std::string user = "") {
        realm = std::move(realm_name);
        user_id = user.empty() ? std::string("u_") + std::string(30, '0') + (seed < 16 ? "0" : "") + [&] {
            static const char* digits = "0123456789abcdef";
            std::string out;
            out += digits[seed >> 4];
            out += digits[seed & 15];
            return seed < 16 ? out.substr(1) : out;
        }() : user;
        std::vector<uint8_t> private_key(32, 0);
        private_key[31] = static_cast<uint8_t>(key_seed == 0 ? seed : key_seed);
        private_key[0] = 1;
        this->user = crypto::p256KeyPairFromPrivateKey(private_key).take();
        std::vector<uint8_t> device_seed(32, seed);
        device_keys = crypto::SoftwareDeviceKeys::fromSeed(device_seed).take();
        identity::NewDevice device;
        device.name = "pc";
        device.signing_key = device_keys->signingPublicKey();
        device.key_agreement_key = device_keys->keyAgreementPublicKey();
        device.key_agreement_signature = secure::signKeyAgreementKey(*device_keys).value();
        list = identity::createFirstDeviceList(user_id, realm, device, 1700000000, this->user.private_key.view()).take();
        fp = secure::userKeyFingerprint(this->user.public_key).value();
        own.valid = true;
        own.user_fp = fp;
        own.user_public_key = this->user.public_key;
        own.user_id = user_id;
        own.realm = realm;
        own.name = "Name " + std::to_string(seed);
        own.signed_device_list = list.signed_device_list;
        own.devices = chat::devicesOfList(list.signed_device_list);
        own.self_device = own.devices.front();
        chat::ContactPairing::Options options;
        options.wall_seconds = [] { return uint64_t{1700000100}; };
        engine = std::make_unique<chat::ContactPairing>(*directory, options);
        engine->setOwn(own);
    }
    std::string fpHex() const { return chat::fingerprintKey(fp); }
};

// Pametovy relay pro jednu pozvanku: prenasi akce jedne strany jako udalosti druhe.
struct Relay {
    Account&             a;
    Account&             b;
    std::vector<uint8_t> box_a;
    std::vector<uint8_t> box_b;
    control::InviteHandle handle{};
    std::string          state = "waiting";   // pro invite_status
    uint32_t             window = 300;        // sekundy na schvaleni
    std::vector<chat::PairingAction> seen_a, seen_b;

    void toA(const device::Event& event, uint64_t now) { REQUIRE(a.engine->handleEvent(event, now)); }
    void toB(const device::Event& event, uint64_t now) { REQUIRE(b.engine->handleEvent(event, now)); }

    // Preda vsechny cekajici akce obou stran jako udalosti; opakuje, dokud neco bylo.
    void pump(uint64_t now) {
        for (int round = 0; round < 12; ++round) {
            std::vector<chat::PairingAction> from_a = a.engine->takeActions();
            std::vector<chat::PairingAction> from_b = b.engine->takeActions();
            if (from_a.empty() && from_b.empty()) return;
            for (const chat::PairingAction& action : from_a) {
                seen_a.push_back(action);
                switch (action.kind) {
                    case chat::ActionKind::InviteCreate:
                        handle = action.handle;
                        box_a = action.box;
                        toA(device::InviteCreated{action.handle, 300}, now);
                        break;
                    case chat::ActionKind::InviteDone:
                        state = "done";
                        toA(device::InviteApproved{action.handle}, now);
                        toB(device::InviteResultReceived{action.handle, control::InviteOutcome::Done}, now);
                        break;
                    case chat::ActionKind::InviteReject:
                        state = "rejected";
                        toA(device::InviteRejectDone{action.handle}, now);
                        toB(device::InviteResultReceived{action.handle, control::InviteOutcome::Rejected}, now);
                        break;
                    case chat::ActionKind::InviteCancel: toA(device::InviteCancelDone{action.handle}, now); break;
                    default: break;
                }
            }
            for (const chat::PairingAction& action : from_b) {
                seen_b.push_back(action);
                switch (action.kind) {
                    case chat::ActionKind::InviteFetch: toB(device::InviteFetched{action.handle, box_a}, now); break;
                    case chat::ActionKind::InviteAccept:
                        box_b = action.box;
                        toB(device::InviteAccepted{action.handle, window}, now);
                        toA(device::InviteRequested{action.handle, action.box, window}, now);
                        break;
                    case chat::ActionKind::InviteStatus: {
                        device::InviteStatusReceived status{action.handle, control::InviteState::Waiting, 60};
                        if (state == "done") status.state = control::InviteState::Done;
                        if (state == "rejected") status.state = control::InviteState::Rejected;
                        if (state == "expired") status.state = control::InviteState::Expired;
                        toB(status, now);
                        break;
                    }
                    default: break;
                }
            }
        }
    }
};

// Parovani az po stav "A ma zadost": QR, kod, fetch, potvrzeni B.
void pairUntilRequest(Relay& relay, uint64_t now) {
    REQUIRE(relay.a.engine->createInvitation(now).ok());
    relay.pump(now);
    const chat::InviterView view = relay.a.engine->inviter(now);
    REQUIRE(view.phase == chat::InviterPhase::QrShown);
    REQUIRE(view.code_text.size() == 51);
    REQUIRE(view.expires_in == 300);
    REQUIRE(relay.b.engine->enterCode(view.code_text, now).ok());
    relay.pump(now);
    REQUIRE(relay.b.engine->invitee(now).phase == chat::InviteePhase::AwaitingConfirm);
    REQUIRE(relay.b.engine->confirmInvitation("Alena", false, now).ok());
    relay.pump(now);
}

bool hasMessage(chat::ContactPairing& engine, chat::Msg message) {
    bool found = false;
    for (const chat::PairingNote& note : engine.takeNotes()) {
        if (note.kind == chat::NoteKind::Message && note.message == message) found = true;
    }
    return found;
}

}  // namespace

TEST_CASE("pairing: both sides become contacts, aliases and security codes match") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 1000);
    chat::InviterView view = a.engine->inviter(1000);
    REQUIRE(view.phase == chat::InviterPhase::RequestPending);
    CHECK(view.suggested_name == "Name 2");
    CHECK(view.can_approve);
    CHECK(view.security_code == b.engine->invitee(1000).security_code);   // oba vidi tentyz kod
    CHECK(view.security_code.size() == 16 * 4 + 15);
    // Schvaleni bez aliasu nebo bez codes_match se odmitne.
    CHECK(a.engine->approve("", true, false, 1000).code == ithaca::ErrorCode::InvalidArgument);
    CHECK(a.engine->approve("  ", true, false, 1000).code == ithaca::ErrorCode::InvalidArgument);
    CHECK(a.engine->approve("Bob", false, false, 1000).code == ithaca::ErrorCode::InvalidArgument);
    CHECK(a.engine->inviter(1000).phase == chat::InviterPhase::RequestPending);
    REQUIRE(a.engine->approve("Bob", true, false, 1000).ok());
    relay.pump(1000);
    CHECK(a.engine->inviter(1000).phase == chat::InviterPhase::Done);
    const chat::ContactRecord* at_a = chat::findContact(a.engine->data(), b.fp);
    REQUIRE(at_a != nullptr);
    CHECK(at_a->state == chat::ContactState::Active);
    CHECK(at_a->alias == "Bob");
    CHECK(at_a->suggested_name == "Name 2");
    CHECK(at_a->verified);
    // B je pending_out, aktivni az po relaci od A.
    const chat::ContactRecord* at_b = chat::findContact(b.engine->data(), a.fp);
    REQUIRE(at_b != nullptr);
    CHECK(at_b->state == chat::ContactState::PendingOut);
    CHECK(at_b->alias == "Alena");
    CHECK(b.engine->invitee(1000).phase == chat::InviteePhase::WaitingContact);
    CHECK_FALSE(b.engine->onContactSession(b.fp));   // cizi otisk nic nemeni
    CHECK(b.engine->onContactSession(a.fp));
    CHECK(chat::findContact(b.engine->data(), a.fp)->state == chat::ContactState::Active);
    CHECK(b.engine->invitee(1000).phase == chat::InviteePhase::Done);
    // Adresare zarizeni maji kontakt pripnuty.
    CHECK(a.directory->find(b.user_id).has_value());
    CHECK(b.directory->find(a.user_id).has_value());
    // Nic se neukladalo jako pending_in.
    for (const chat::ContactRecord& item : a.engine->data().contacts) CHECK(item.state != chat::ContactState::PendingIn);
}

TEST_CASE("pairing: approval window is counted from the remaining seconds with a two second reserve") {
    Account a(1), b(2);
    Relay   relay{a, b};
    relay.window = 120;
    pairUntilRequest(relay, 10000);
    // Zadost prisla v case 10000 ms, relay dava 120 s: tlacitko plati do 10000 + 118000.
    CHECK(a.engine->inviter(10000).approve_expires_in == 118);
    CHECK(a.engine->inviter(127999).can_approve);
    CHECK_FALSE(a.engine->inviter(128000).can_approve);
    const ithaca::Status late = a.engine->approve("Bob", true, false, 128000);
    CHECK(late.code == ithaca::ErrorCode::Timeout);
    CHECK(a.engine->inviter(128000).phase == chat::InviterPhase::Ended);
    CHECK(hasMessage(*a.engine, chat::Msg::ApprovalExpired));
    CHECK(a.engine->takeActions().empty());   // nic se neposle: zadost zanikne sama
    CHECK(chat::findContact(a.engine->data(), b.fp) == nullptr);
}

TEST_CASE("pairing: tick ends an unscanned QR after five minutes and an approval after the window") {
    Account a(1), b(2);
    Relay   relay{a, b};
    REQUIRE(a.engine->createInvitation(0).ok());
    relay.pump(0);
    a.engine->tick(299999);
    CHECK(a.engine->inviter(299999).phase == chat::InviterPhase::QrShown);
    CHECK(a.engine->inviter(299999).expires_in == 1);
    a.engine->tick(300000);
    CHECK(a.engine->inviter(300000).phase == chat::InviterPhase::Ended);
    CHECK(hasMessage(*a.engine, chat::Msg::QrExpired));
    // Druhe zadost: tick po lhute zavre dialog.
    Account c(3), d(4);
    Relay   second{c, d};
    pairUntilRequest(second, 0);
    c.engine->tick(297999);
    CHECK(c.engine->inviter(297999).phase == chat::InviterPhase::RequestPending);
    c.engine->tick(298000);
    CHECK(c.engine->inviter(298000).phase == chat::InviterPhase::Ended);
}

TEST_CASE("pairing: only one live invitation, closing the dialog cancels it") {
    Account a(1);
    REQUIRE(a.engine->createInvitation(0).ok());
    std::vector<chat::PairingAction> first = a.engine->takeActions();
    REQUIRE(first.size() == 1);
    REQUIRE(a.engine->createInvitation(1).ok());
    std::vector<chat::PairingAction> second = a.engine->takeActions();
    REQUIRE(second.size() == 2);
    CHECK(second[0].kind == chat::ActionKind::InviteCancel);
    CHECK(second[0].handle == first[0].handle);
    CHECK(second[1].kind == chat::ActionKind::InviteCreate);
    CHECK(second[1].handle != first[0].handle);
    REQUIRE(a.engine->closeInvitation(2).ok());
    std::vector<chat::PairingAction> closing = a.engine->takeActions();
    REQUIRE(closing.size() == 1);
    CHECK(closing[0].kind == chat::ActionKind::InviteCancel);
    CHECK(closing[0].handle == second[1].handle);
    CHECK(a.engine->inviter(2).phase == chat::InviterPhase::Idle);
    CHECK(a.engine->inviter(2).code_text.empty());   // tajemstvi pryc
}

TEST_CASE("pairing: a typo is a local error, the relay is not asked") {
    Account a(1), b(2);
    Relay   relay{a, b};
    REQUIRE(a.engine->createInvitation(0).ok());
    relay.pump(0);
    std::string code = a.engine->inviter(0).code_text;
    code[3] = code[3] == 'A' ? 'B' : 'A';
    CHECK(b.engine->enterCode(code, 0).code == ithaca::ErrorCode::InvalidArgument);
    CHECK(b.engine->takeActions().empty());
    CHECK(hasMessage(*b.engine, chat::Msg::CodeTypo));
}

TEST_CASE("pairing: rejection shows the failure message on B and keeps nothing") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    REQUIRE(a.engine->reject(0).ok());
    relay.pump(0);
    CHECK(hasMessage(*b.engine, chat::Msg::InviteRejected));
    CHECK(b.engine->invitee(0).phase == chat::InviteePhase::Ended);
    CHECK(chat::findContact(b.engine->data(), a.fp) == nullptr);
    CHECK(chat::findContact(a.engine->data(), b.fp) == nullptr);
    CHECK_FALSE(b.directory->find(a.user_id).has_value());
}

TEST_CASE("pairing: B polls invite_status after the window and shows the five minute message") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    CHECK(b.engine->invitee(0).phase == chat::InviteePhase::WaitingApproval);
    b.engine->tick(300000);
    CHECK(b.engine->takeActions().empty());   // jeste ne: dotaz az po expires_in + 1 s
    b.engine->tick(301000);
    std::vector<chat::PairingAction> polled = b.engine->takeActions();
    REQUIRE(polled.size() == 1);
    CHECK(polled[0].kind == chat::ActionKind::InviteStatus);
    relay.state = "expired";
    b.engine->handleEvent(device::InviteStatusReceived{polled[0].handle, control::InviteState::Expired, 0}, 301000);
    CHECK(hasMessage(*b.engine, chat::Msg::FiveMinutes));
    CHECK(chat::findContact(b.engine->data(), a.fp) == nullptr);
}

TEST_CASE("pairing: B learns the result by polling when invite_result was missed") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    // A schvali, ale B zpravu invite_result nedostal (byl odpojen): ptá se po lhute.
    REQUIRE(a.engine->approve("Bob", true, false, 0).ok());
    for (const chat::PairingAction& action : a.engine->takeActions()) {
        if (action.kind == chat::ActionKind::InviteDone) a.engine->handleEvent(device::InviteApproved{action.handle}, 0);
    }
    b.engine->tick(301000);
    std::vector<chat::PairingAction> polled = b.engine->takeActions();
    REQUIRE(polled.size() == 1);
    b.engine->handleEvent(device::InviteStatusReceived{polled[0].handle, control::InviteState::Done, 0}, 301000);
    CHECK(b.engine->invitee(301000).phase == chat::InviteePhase::WaitingContact);
    CHECK(chat::findContact(b.engine->data(), a.fp)->relay_done);
}

TEST_CASE("pairing: pending_out survives a restart and asks the relay right away") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    chat::ContactData saved = b.engine->data();
    REQUIRE(saved.contacts.size() == 1);
    REQUIRE(saved.contacts[0].state == chat::ContactState::PendingOut);
    identity::ContactDirectory fresh;
    chat::ContactPairing::Options options;
    chat::ContactPairing restarted(fresh, options);
    restarted.setOwn(b.own);
    restarted.load(saved, 50);
    CHECK(fresh.find(a.user_id).has_value());   // znovu pripnuto
    restarted.tick(50);
    std::vector<chat::PairingAction> polled = restarted.takeActions();
    REQUIRE(polled.size() == 1);
    CHECK(polled[0].kind == chat::ActionKind::InviteStatus);
}

TEST_CASE("pairing: special cases of chapter 3.5") {
    SUBCASE("own account") {
        Account a(1), same(1);
        Relay   relay{a, same};
        REQUIRE(a.engine->createInvitation(0).ok());
        relay.pump(0);
        REQUIRE(same.engine->enterCode(a.engine->inviter(0).code_text, 0).ok());
        relay.pump(0);
        CHECK(hasMessage(*same.engine, chat::Msg::OwnAccount));
        CHECK(same.engine->invitee(0).phase == chat::InviteePhase::Ended);
    }
    SUBCASE("foreign realm") {
        Account a(1), other(2, "ssh");
        Relay   relay{a, other};
        REQUIRE(a.engine->createInvitation(0).ok());
        relay.pump(0);
        REQUIRE(other.engine->enterCode(a.engine->inviter(0).code_text, 0).ok());
        relay.pump(0);
        CHECK(hasMessage(*other.engine, chat::Msg::ForeignRealm));
        CHECK(other.engine->takeActions().empty());
    }
    SUBCASE("device overlap") {
        Account a(1), b(2);
        b.own.devices = a.own.devices;   // stejne zarizeni v obou seznamech
        b.engine->setOwn(b.own);
        Relay relay{a, b};
        REQUIRE(a.engine->createInvitation(0).ok());
        relay.pump(0);
        REQUIRE(b.engine->enterCode(a.engine->inviter(0).code_text, 0).ok());
        relay.pump(0);
        CHECK(hasMessage(*b.engine, chat::Msg::DeviceOverlap));
    }
    SUBCASE("already a contact: nothing is sent and the invitation stays alive") {
        Account a(1), b(2);
        Relay   relay{a, b};
        pairUntilRequest(relay, 0);
        REQUIRE(a.engine->approve("Bob", true, false, 0).ok());
        relay.pump(0);
        REQUIRE(b.engine->onContactSession(a.fp));
        (void)b.engine->takeNotes();
        // Druha pozvanka od A: B uz je kontakt.
        REQUIRE(a.engine->createInvitation(1).ok());
        relay.pump(1);
        REQUIRE(b.engine->enterCode(a.engine->inviter(1).code_text, 1).ok());
        relay.pump(1);
        CHECK(hasMessage(*b.engine, chat::Msg::AlreadyContact));
        CHECK(a.engine->inviter(1).phase == chat::InviterPhase::QrShown);   // QR zije dal
    }
    SUBCASE("blocked requester: A is warned, nothing is answered") {
        Account a(1), b(2);
        Relay   relay{a, b};
        // A blokuje B (zaznam z drivejsi znamosti).
        chat::ContactData data;
        data.blocks.push_back(chat::BlockMark{b.fp, b.user_id});
        a.engine->load(data, 0);
        REQUIRE(a.engine->createInvitation(0).ok());
        relay.pump(0);
        REQUIRE(b.engine->enterCode(a.engine->inviter(0).code_text, 0).ok());
        relay.pump(0);
        REQUIRE(b.engine->confirmInvitation("Alena", false, 0).ok());
        relay.pump(0);
        CHECK(hasMessage(*a.engine, chat::Msg::BlockedRequester));
        CHECK(a.engine->inviter(0).phase == chat::InviterPhase::Ended);
        for (const chat::PairingAction& action : relay.seen_a) CHECK(action.kind != chat::ActionKind::InviteReject);   // B nic nedostane
        CHECK(b.engine->invitee(0).phase == chat::InviteePhase::WaitingApproval);
        // B po lhute uvidi jen hlasku o peti minutach.
        b.engine->tick(301000);
        std::vector<chat::PairingAction> polled = b.engine->takeActions();
        REQUIRE(polled.size() == 1);
        b.engine->handleEvent(device::InviteStatusReceived{polled[0].handle, control::InviteState::Expired, 0}, 301000);
        CHECK(hasMessage(*b.engine, chat::Msg::FiveMinutes));
    }
    SUBCASE("blocked on the entering side") {
        Account a(1), b(2);
        chat::ContactData data;
        data.blocks.push_back(chat::BlockMark{a.fp, a.user_id});
        b.engine->load(data, 0);
        Relay relay{a, b};
        REQUIRE(a.engine->createInvitation(0).ok());
        relay.pump(0);
        REQUIRE(b.engine->enterCode(a.engine->inviter(0).code_text, 0).ok());
        relay.pump(0);
        CHECK(hasMessage(*b.engine, chat::Msg::BlockedLocal));
    }
}

TEST_CASE("pairing: key change needs an explicit confirmation and replaces the old pin") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    REQUIRE(a.engine->approve("Bob", true, false, 0).ok());
    relay.pump(0);
    REQUIRE(b.engine->onContactSession(a.fp));
    // A se vrati se stejnym uctem a novym klicem.
    Account a2(1, "apchat", 77, a.user_id);
    REQUIRE(a2.fp != a.fp);
    Relay again{a2, b};
    REQUIRE(a2.engine->createInvitation(5).ok());
    again.pump(5);
    REQUIRE(b.engine->enterCode(a2.engine->inviter(5).code_text, 5).ok());
    again.pump(5);
    chat::InviteeView view = b.engine->invitee(5);
    REQUIRE(view.phase == chat::InviteePhase::AwaitingConfirm);
    CHECK(view.key_change);
    CHECK(chat::findContact(b.engine->data(), a.fp)->state == chat::ContactState::KeyChanged);
    CHECK(hasMessage(*b.engine, chat::Msg::KeyChanged));
    CHECK(b.engine->confirmInvitation("Alena", false, 5).code == ithaca::ErrorCode::InvalidArgument);
    REQUIRE(b.engine->confirmInvitation("Alena", true, 5).ok());
    again.pump(5);
    CHECK(chat::findContact(b.engine->data(), a.fp) == nullptr);   // stary zaznam nahrazen
    CHECK(chat::findContact(b.engine->data(), a2.fp)->state == chat::ContactState::PendingOut);
}

TEST_CASE("contacts: remove keeps the alias, block marks the fingerprint, unblock restores nothing") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    REQUIRE(a.engine->approve("Bob", true, false, 0).ok());
    relay.pump(0);
    (void)a.engine->takeNotes();
    REQUIRE(a.engine->removeContact(b.fp).ok());
    std::vector<chat::PairingAction> actions = a.engine->takeActions();
    REQUIRE(actions.size() == 1);
    CHECK(actions[0].kind == chat::ActionKind::ContactRemove);
    CHECK(actions[0].user_id == b.user_id);
    const chat::ContactRecord* removed = chat::findContact(a.engine->data(), b.fp);
    REQUIRE(removed != nullptr);
    CHECK(removed->state == chat::ContactState::Removed);
    CHECK(removed->alias == "Bob");
    CHECK_FALSE(a.directory->find(b.user_id).has_value());
    CHECK(a.engine->removeContact(b.fp).ok());   // opakovane odebrani nic nedela
    CHECK(a.engine->takeActions().empty());
    CHECK(a.engine->removeContact(chat::Fingerprint{}).code == ithaca::ErrorCode::NotFound);
    // Blokace.
    REQUIRE(a.engine->blockContact(b.fp).ok());
    CHECK(chat::findContact(a.engine->data(), b.fp)->state == chat::ContactState::Blocked);
    CHECK(chat::isBlocked(a.engine->data(), b.fp, b.user_id));
    REQUIRE(a.engine->unblockContact(b.fp).ok());
    CHECK(chat::findContact(a.engine->data(), b.fp)->state == chat::ContactState::Removed);
    CHECK_FALSE(a.directory->find(b.user_id).has_value());   // nic se neobnovilo
    CHECK(a.engine->unblockContact(b.fp).code == ithaca::ErrorCode::NotFound);
}

TEST_CASE("contacts: re-pairing a removed contact keeps the record and the alias can be changed") {
    Account a(1), b(2);
    Relay   relay{a, b};
    pairUntilRequest(relay, 0);
    REQUIRE(a.engine->approve("Bob", true, false, 0).ok());
    relay.pump(0);
    REQUIRE(a.engine->removeContact(b.fp).ok());
    (void)a.engine->takeActions();
    REQUIRE(a.engine->setAlias(b.fp, "Bobik").ok());
    CHECK(chat::findContact(a.engine->data(), b.fp)->alias == "Bobik");
    CHECK(a.engine->setAlias(b.fp, "").code == ithaca::ErrorCode::InvalidArgument);
    // Znovu spárovani (druha strana kontakt take odebrala): stejny otisk, zaznam se nahradi aktivnim a alias je nove zvoleny.
    REQUIRE(b.engine->onContactSession(a.fp));
    REQUIRE(b.engine->removeContact(a.fp).ok());
    (void)b.engine->takeActions();
    Relay second{a, b};
    REQUIRE(a.engine->createInvitation(10).ok());
    second.pump(10);
    REQUIRE(b.engine->enterCode(a.engine->inviter(10).code_text, 10).ok());
    second.pump(10);
    REQUIRE(b.engine->invitee(10).phase == chat::InviteePhase::AwaitingConfirm);
    REQUIRE(b.engine->confirmInvitation("Alena2", false, 10).ok());
    second.pump(10);
    REQUIRE(a.engine->approve("Bob2", true, false, 10).ok());
    second.pump(10);
    CHECK(chat::findContact(a.engine->data(), b.fp)->state == chat::ContactState::Active);
    CHECK(chat::findContact(a.engine->data(), b.fp)->alias == "Bob2");
    CHECK(a.engine->data().contacts.size() == 1);   // zaznam nahrazen, ne zdvojen
    CHECK(b.engine->onContactSession(a.fp));
    CHECK(chat::findContact(b.engine->data(), a.fp)->alias == "Alena2");
}
