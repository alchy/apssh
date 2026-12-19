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

TEST_CASE("reminder: repeat_weekdays_mask (Po-Ne), validace <= 0x7F a opakovani po Ack") {
    // 1. CBOR round-trip s maskou Po + St + Pa.
    const uint8_t mon_wed_fri = static_cast<uint8_t>(kWeekdayMon | kWeekdayWed | kWeekdayFri);
    ReminderPayload p;
    p.reminder_id          = remId(0x51);
    p.op                   = ReminderOp::Offer;
    p.fire_at_ms           = 4ull * 86400000ull + 7ull * 3600000ull;  // Pondeli 1970-01-05 07:00 UTC
    p.text                 = "Ranni budik Po/St/Pa";
    p.repeat_weekdays_mask = mon_wed_fri;

    auto enc = encodeReminderPayload(p);
    REQUIRE(enc.ok());
    auto dec = decodeReminderPayload(enc.value());
    REQUIRE(dec.ok());
    CHECK(dec.value() == p);
    CHECK(dec.value().repeat_weekdays_mask == mon_wed_fri);

    // Maska > 0x7F (neplatny bit 7) musi byt odmitnuta.
    ReminderPayload bad_mask = p;
    bad_mask.repeat_weekdays_mask = 0x80u;
    CHECK(!encodeReminderPayload(bad_mask).ok());

    // 2. Opakovany budik po zazvoneni a Ack se automaticky preplanuje na dalsi shodneho dne (Streda).
    ReminderEngine engine;
    const auto cid   = convId(0x10);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    REQUIRE(engine.applyEvent(cid, alice, p, 1000).ok());
    ReminderPayload acc = p;
    acc.op = ReminderOp::Accept;
    REQUIRE(engine.applyEvent(cid, bob, acc, 1100).ok());

    // Spusteni v Pondeli 07:00 UTC -> Ringing.
    CHECK(engine.tick(p.fire_at_ms) == 1);
    REQUIRE(engine.findReminder(cid, p.reminder_id)->state == ReminderState::Ringing);

    // Ack presune opakovany budik do Accepted na Stredu (+2 dny) ve stejny cas 07:00 UTC.
    ReminderPayload ack = p;
    ack.op = ReminderOp::Ack;
    REQUIRE(engine.applyEvent(cid, bob, ack, p.fire_at_ms + 5000).ok());
    const auto* rec = engine.findReminder(cid, p.reminder_id);
    REQUIRE(rec != nullptr);
    CHECK(rec->state == ReminderState::Accepted);
    CHECK(rec->isRepeating());
    CHECK(rec->fire_at_ms == p.fire_at_ms + 2ull * 86400000ull);
    CHECK(engine.activeCount(cid) == 1);
}

TEST_CASE("reminder: snooze (+5 min) a nextActiveReminder() prepne na druhy budik po odlozeni") {
    ReminderEngine engine;
    const auto cid   = convId(0x20);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    const auto id_a = remId(0xA1);
    const auto id_b = remId(0xB2);

    // Zatim zadny aktivni budik.
    CHECK(!engine.nextActiveReminder().has_value());

    // Budik A v case t = 100 000 ms, Budik B v case t = 200 000 ms (o 100 s pozdeji).
    ReminderPayload offer_a{id_a, ReminderOp::Offer, 100000ull, "Budik A"};
    ReminderPayload offer_b{id_b, ReminderOp::Offer, 200000ull, "Budik B"};
    REQUIRE(engine.applyEvent(cid, alice, offer_a, 1000).ok());
    REQUIRE(engine.applyEvent(cid, alice, offer_b, 1000).ok());

    // Pending nabidky se v horni liste aktivnich budiku nezobrazuji.
    CHECK(!engine.nextActiveReminder().has_value());

    // Bob prijme oba budiky -> oba jsou Accepted.
    ReminderPayload acc_a{id_a, ReminderOp::Accept, 100000ull, "Budik A"};
    ReminderPayload acc_b{id_b, ReminderOp::Accept, 200000ull, "Budik B"};
    REQUIRE(engine.applyEvent(cid, bob, acc_a, 2000).ok());
    REQUIRE(engine.applyEvent(cid, bob, acc_b, 2000).ok());

    // Pred zazvonenim je nejblizsi Budik A.
    auto next1 = engine.nextActiveReminder();
    REQUIRE(next1.has_value());
    CHECK(next1->reminder_id == id_a);
    CHECK(next1->state == ReminderState::Accepted);

    // Snooze nad Accepted (nevyzvanejicim) budikem musi selhat.
    CHECK(!engine.snooze(formatReminderIdHex(id_a), 50000ull).ok());

    // V case t = 100 000 ms zacne zvonit Budik A -> Ringing ma vzdy prednost.
    CHECK(engine.tick(100000ull) == 1);
    auto next2 = engine.nextActiveReminder();
    REQUIRE(next2.has_value());
    CHECK(next2->reminder_id == id_a);
    CHECK(next2->state == ReminderState::Ringing);

    // Odlozeni Budiku A o vychozich 5 minut (300 000 ms): novy cas A = 400 000 ms > cas B (200 000 ms)!
    REQUIRE(engine.snooze(formatReminderIdHex(id_a), 100000ull).ok());
    const auto* rec_a = engine.findReminder(cid, id_a);
    REQUIRE(rec_a != nullptr);
    CHECK(rec_a->state == ReminderState::Accepted);
    CHECK(rec_a->triggerAtMs() == 400000ull);

    // nextActiveReminder() musi okamzite prepnout na Budik B (200 000 ms < 400 000 ms)!
    auto next3 = engine.nextActiveReminder();
    REQUIRE(next3.has_value());
    CHECK(next3->reminder_id == id_b);
    CHECK(next3->state == ReminderState::Accepted);
    CHECK(next3->triggerAtMs() == 200000ull);

    // Neplatne hex ID v snooze musi selhat.
    CHECK(!engine.snooze("not-a-valid-hex", 100000ull).ok());
}

TEST_CASE("reminder: H-2 O(1) Ack z roku 1970 do 2026 a L-3 zachovani puvodniho casu po snooze") {
    ReminderEngine engine;
    const auto cid   = convId(0x30);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    // 1. H-2: Budik z roku 1970 (Pondeli 1970-01-05 07:00 UTC), Ack v roce 2026 -> okamzity O(1) vypocet.
    const uint64_t kMsPerDay   = 86400000ull;
    const uint64_t kSevenAmMs  = 7ull * 3600000ull;
    const uint64_t mon_1970    = 4ull * kMsPerDay + kSevenAmMs;
    const uint8_t  mon_wed_fri = static_cast<uint8_t>(kWeekdayMon | kWeekdayWed | kWeekdayFri);

    ReminderPayload offer_1970{remId(0x70), ReminderOp::Offer, mon_1970, "Stary opakovany budik", mon_wed_fri};
    REQUIRE(engine.applyEvent(cid, alice, offer_1970, 1000).ok());
    ReminderPayload acc_1970 = offer_1970;
    acc_1970.op = ReminderOp::Accept;
    REQUIRE(engine.applyEvent(cid, bob, acc_1970, 2000).ok());

    // 2026-12-19 je sobota (~20806 dni po 1970-01-01), now_ms = 12:00 UTC -> dalsi Po/St/Pa je Pondeli 2026-12-21 07:00 UTC.
    const uint64_t now_2026 = 1797681600000ull;  // 2026-12-19 12:00:00 UTC
    CHECK(engine.tick(now_2026) == 1);
    ReminderPayload ack_1970 = offer_1970;
    ack_1970.op = ReminderOp::Ack;
    REQUIRE(engine.applyEvent(cid, bob, ack_1970, now_2026).ok());

    const auto* r_1970 = engine.findReminder(cid, remId(0x70));
    REQUIRE(r_1970 != nullptr);
    CHECK(r_1970->state == ReminderState::Accepted);
    CHECK(r_1970->fire_at_ms > now_2026);
    CHECK((r_1970->fire_at_ms % kMsPerDay) == kSevenAmMs);
    const uint64_t next_wd = ((r_1970->fire_at_ms / kMsPerDay) + 3u) % 7u;
    CHECK((mon_wed_fri & (1u << next_wd)) != 0);

    // 2. L-3: Opakovany budik (07:00 Po/St/Pa) -> snooze(+5 min na 07:05) -> Ack -> dalsi opakovani zustava na 07:00!
    ReminderPayload offer_drift{remId(0x71), ReminderOp::Offer, mon_1970, "Bez driftu", mon_wed_fri};
    REQUIRE(engine.applyEvent(cid, alice, offer_drift, 1000).ok());
    ReminderPayload acc_drift = offer_drift;
    acc_drift.op = ReminderOp::Accept;
    REQUIRE(engine.applyEvent(cid, bob, acc_drift, 1100).ok());

    CHECK(engine.tick(mon_1970) == 1);
    REQUIRE(engine.snooze(cid, remId(0x71), mon_1970, 300000ull).ok());
    CHECK(engine.findReminder(cid, remId(0x71))->fire_at_ms == mon_1970 + 300000ull);  // 07:05

    CHECK(engine.tick(mon_1970 + 300000ull) == 1);
    ReminderPayload ack_drift = offer_drift;
    ack_drift.op = ReminderOp::Ack;
    REQUIRE(engine.applyEvent(cid, bob, ack_drift, mon_1970 + 300000ull).ok());

    const auto* r_drift = engine.findReminder(cid, remId(0x71));
    REQUIRE(r_drift != nullptr);
    CHECK(r_drift->state == ReminderState::Accepted);
    CHECK(r_drift->fire_at_ms == mon_1970 + 2ull * kMsPerDay);  // Streda presne 07:00, ne 07:05!
    CHECK((r_drift->fire_at_ms % kMsPerDay) == kSevenAmMs);
}

TEST_CASE("reminder: M-5 nealokuje na ne-Offer, M-6 snooze max 24 h a preference Ringing, L-5 bounds-check") {
    ReminderEngine engine;
    const auto cid1  = convId(0x41);
    const auto cid2  = convId(0x42);
    const auto alice = userFp(0x11);
    const auto bob   = userFp(0x22);

    // M-5: Ne-Offer pro neznamou konverzaci vrati NotFound.
    ReminderPayload stray_acc{remId(0x99), ReminderOp::Accept, 500000ull, "Neexistuje"};
    CHECK(engine.applyEvent(convId(0xFE), bob, stray_acc, 1000).code == ErrorCode::NotFound);

    // M-6: Kolize stejneho ReminderId ve dvou konverzacich: cid1 je Accepted, cid2 je Ringing.
    const auto shared_id = remId(0xCC);
    REQUIRE(engine.applyEvent(cid1, alice, {shared_id, ReminderOp::Offer, 900000ull, "Budik 1"}, 1000).ok());
    REQUIRE(engine.applyEvent(cid1, bob,   {shared_id, ReminderOp::Accept, 900000ull, "Budik 1"}, 1100).ok());
    REQUIRE(engine.applyEvent(cid2, alice, {shared_id, ReminderOp::Offer, 500000ull, "Budik 2"}, 1000).ok());
    REQUIRE(engine.applyEvent(cid2, bob,   {shared_id, ReminderOp::Accept, 500000ull, "Budik 2"}, 1100).ok());

    CHECK(engine.tick(500000ull) == 1);
    CHECK(engine.findReminder(cid1, shared_id)->state == ReminderState::Accepted);
    CHECK(engine.findReminder(cid2, shared_id)->state == ReminderState::Ringing);

    // Snooze > 24 h musi byt odmitnuto.
    CHECK(!engine.snooze(cid2, shared_id, 500000ull, kMaxReminderSnoozeMs + 1u).ok());

    // Globalni snooze(hex) musi uprednostnit Ringing zaznam v cid2!
    REQUIRE(engine.snooze(formatReminderIdHex(shared_id), 500000ull, 300000ull).ok());
    CHECK(engine.findReminder(cid2, shared_id)->state == ReminderState::Accepted);
    CHECK(engine.findReminder(cid2, shared_id)->fire_at_ms == 800000ull);
    CHECK(engine.findReminder(cid1, shared_id)->fire_at_ms == 900000ull);

    // L-5: Bounds-check *Name(enum) s fallbackem "unknown".
    CHECK(std::string_view(reminderOpName(static_cast<ReminderOp>(255))) == "unknown");
    CHECK(std::string_view(reminderStateName(static_cast<ReminderState>(255))) == "unknown");
}
