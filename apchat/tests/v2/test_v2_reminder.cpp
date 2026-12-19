// @component apchat-tests
// @purpose   Unit testy ReminderEngine (reminder.1): CBOR round-trip, stavovy automat, autorizace a strop 16 aktivnich pripominek.
// @depends   core, ap_codec, apchat_modules
// @thread    test
#include <apchat/v2/reminder.h>

#include <doctest.h>

#include <string>

using namespace apchat::v2;

namespace {

ConversationId convId(uint8_t v) {
    ConversationId c{};
    c.fill(v);
    return c;
}

UserFp userFp(uint8_t v) {
    UserFp fp{};
    fp.fill(v);
    return fp;
}

ReminderId remId(uint8_t v) {
    ReminderId id{};
    id.fill(v);
    return id;
}

}  // namespace

TEST_CASE("reminder: CBOR round-trip a validace textu bez ridicich znaku") {
    ReminderPayload p;
    p.reminder_id = remId(0x42);
    p.op          = ReminderOp::Offer;
    p.fire_at_ms  = 1766000000000ull;
    p.text        = "Vyzvednout deti ze skoly";

    auto enc = encodeReminderPayload(p);
    REQUIRE(enc.ok());
    auto dec = decodeReminderPayload(enc.value());
    REQUIRE(dec.ok());
    CHECK(dec.value() == p);

    // Prazdny text nebo ridici znaky musi byt odmitnuty.
    ReminderPayload bad_empty = p;
    bad_empty.text.clear();
    CHECK(!encodeReminderPayload(bad_empty).ok());

    ReminderPayload bad_ctrl = p;
    bad_ctrl.text = "Budik\x07zvoneni";
    CHECK(!encodeReminderPayload(bad_ctrl).ok());

    ReminderPayload bad_long = p;
    bad_long.text = std::string(kMaxReminderTextBytes + 1, 'a');
    CHECK(!encodeReminderPayload(bad_long).ok());
}

TEST_CASE("reminder: stavovy automat offer -> accept -> ack, offer -> decline a cancel") {
    ReminderEngine engine;
    const auto cid   = convId(1);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    // 1. Alice nabidne pripominku -> stav MUSI byt Pending (nikdy rovnou Accepted).
    ReminderPayload offer{remId(1), ReminderOp::Offer, 1766000000000ull, "Schuzka v 15:00"};
    REQUIRE(engine.applyEvent(cid, alice, offer, 1000).ok());
    const auto* r1 = engine.findReminder(cid, remId(1));
    REQUIRE(r1 != nullptr);
    CHECK(r1->state == ReminderState::Pending);
    CHECK(engine.activeCount(cid) == 1);

    // Odesilatel (Alice) NESMI prijmout, odmitnout ani acknout vlastni nabidku v 1:1 konverzaci!
    ReminderPayload alice_accept{remId(1), ReminderOp::Accept, 1766000000000ull, "Schuzka v 15:00"};
    auto bad_accept = engine.applyEvent(cid, alice, alice_accept, 1100);
    CHECK(!bad_accept.ok());
    CHECK(bad_accept.code == ErrorCode::VerificationFailed);

    ReminderPayload alice_decline{remId(1), ReminderOp::Decline, 1766000000000ull, "Schuzka v 15:00"};
    CHECK(!engine.applyEvent(cid, alice, alice_decline, 1100).ok());

    // Ack z Pending musi selhat i pro prijemce (Boba).
    ReminderPayload early_ack{remId(1), ReminderOp::Ack, 1766000000000ull, "Schuzka v 15:00"};
    CHECK(!engine.applyEvent(cid, bob, early_ack, 1200).ok());

    // Prijemce (Bob) prijme -> Accepted.
    ReminderPayload bob_accept{remId(1), ReminderOp::Accept, 1766000000000ull, "Schuzka v 15:00"};
    REQUIRE(engine.applyEvent(cid, bob, bob_accept, 1300).ok());
    CHECK(engine.findReminder(cid, remId(1))->state == ReminderState::Accepted);
    CHECK(engine.activeCount(cid) == 1);

    // Prijemce (Bob) potvrdi zazvoneni -> Acknowledged (uvolni aktivni slot).
    ReminderPayload bob_ack{remId(1), ReminderOp::Ack, 1766000000000ull, "Schuzka v 15:00"};
    REQUIRE(engine.applyEvent(cid, bob, bob_ack, 1400).ok());
    CHECK(engine.findReminder(cid, remId(1))->state == ReminderState::Acknowledged);
    CHECK(engine.activeCount(cid) == 0);

    // 2. Tok offer -> decline.
    ReminderPayload offer2{remId(2), ReminderOp::Offer, 1766000100000ull, "Nocni budik"};
    REQUIRE(engine.applyEvent(cid, alice, offer2, 2000).ok());
    CHECK(engine.activeCount(cid) == 1);

    // Bob nesmi cancelovat cizi nabidku.
    ReminderPayload bob_cancel{remId(2), ReminderOp::Cancel, 1766000100000ull, "Nocni budik"};
    auto bad_cancel = engine.applyEvent(cid, bob, bob_cancel, 2100);
    CHECK(!bad_cancel.ok());
    CHECK(bad_cancel.code == ErrorCode::VerificationFailed);

    ReminderPayload bob_decline{remId(2), ReminderOp::Decline, 1766000100000ull, "Nocni budik"};
    REQUIRE(engine.applyEvent(cid, bob, bob_decline, 2200).ok());
    CHECK(engine.findReminder(cid, remId(2))->state == ReminderState::Declined);
    CHECK(engine.activeCount(cid) == 0);

    // 3. Tok offer -> cancel odesilatelem.
    ReminderPayload offer3{remId(3), ReminderOp::Offer, 1766000200000ull, "Zrusena schuzka"};
    REQUIRE(engine.applyEvent(cid, alice, offer3, 3000).ok());
    ReminderPayload alice_cancel{remId(3), ReminderOp::Cancel, 1766000200000ull, "Zrusena schuzka"};
    REQUIRE(engine.applyEvent(cid, alice, alice_cancel, 3100).ok());
    CHECK(engine.findReminder(cid, remId(3))->state == ReminderState::Cancelled);
    CHECK(engine.activeCount(cid) == 0);
}

TEST_CASE("reminder: strop 16 aktivnich pripominek na konverzaci proti spamu") {
    ReminderEngine engine;
    const auto cid   = convId(7);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    // 16 aktivnich (cast Pending, cast Accepted) musi projit.
    for (uint8_t i = 0; i < kMaxActiveRemindersPerConversation; ++i) {
        ReminderPayload offer{remId(i), ReminderOp::Offer, 1766000000000ull + i * 1000ull, "Pripominka"};
        REQUIRE(engine.applyEvent(cid, alice, offer, 1000 + i).ok());
        if (i % 2 == 0) {
            ReminderPayload acc{remId(i), ReminderOp::Accept, 1766000000000ull + i * 1000ull, "Pripominka"};
            REQUIRE(engine.applyEvent(cid, bob, acc, 2000 + i).ok());
        }
    }
    CHECK(engine.activeCount(cid) == 16);

    // 17. aktivni pripominka v teze konverzaci musi byt odmitnuta.
    ReminderPayload offer17{remId(17), ReminderOp::Offer, 1766000099000ull, "Spam"};
    CHECK(!engine.applyEvent(cid, alice, offer17, 3000).ok());

    // Po odmitnuti jedne pripominky se slot uvolni a 17. uz projde.
    ReminderPayload dec1{remId(1), ReminderOp::Decline, 1766000001000ull, "Pripominka"};
    REQUIRE(engine.applyEvent(cid, bob, dec1, 3100).ok());
    CHECK(engine.activeCount(cid) == 15);
    REQUIRE(engine.applyEvent(cid, alice, offer17, 3200).ok());
    CHECK(engine.activeCount(cid) == 16);
}
