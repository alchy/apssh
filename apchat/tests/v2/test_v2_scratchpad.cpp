// @component apchat-tests
// @purpose   Unit testy ScratchpadEngine: vytvoreni, prejmenovani obema stranami, hranice slov, konflikty Lamport a stropy 32/64 KiB.
// @depends   core, ap_codec, apchat_modules
// @thread    test
#include <apchat/v2/scratchpad.h>

#include <doctest.h>

#include <string>

using namespace apchat::v2;

namespace {

DeviceId dev(uint8_t v) {
    DeviceId d{};
    d.fill(v);
    return d;
}

PadId padId(uint8_t v) {
    PadId p{};
    p.fill(v);
    return p;
}

ConversationId convId(uint8_t v) {
    ConversationId c{};
    c.fill(v);
    return c;
}

}  // namespace

TEST_CASE("scratchpad: detekce hranice slov") {
    CHECK(!isWordBoundary("ah", "aho"));
    CHECK(!isWordBoundary("aho", "ahoj"));
    CHECK(isWordBoundary("ahoj", "ahoj "));
    CHECK(isWordBoundary("ahoj", "ahoj."));
    CHECK(isWordBoundary("ahoj", "ahoj\n"));
    CHECK(isWordBoundary("ahoj svete", "ahoj"));
    CHECK(!isWordBoundary("stejne", "stejne"));
    // Psani doprostred textu, ktery ma na konci mezeru -> neni hranice slova!
    CHECK(!isWordBoundary("ahoj svete ", "ahojx svete "));
    // Vlozeni mezery doprostred slova -> je hranice slova!
    CHECK(isWordBoundary("ahojsvete ", "ahoj svete "));
}

TEST_CASE("scratchpad: vytvoreni a prejmenovani obema stranami") {
    ScratchpadEngine alice;
    ScratchpadEngine bob;
    const auto cid = convId(1);
    const auto pid = padId(1);
    const auto dev_a = dev(0x10);
    const auto dev_b = dev(0x20);

    // Alice vytvori pad.
    auto create_u = alice.makeCreate(cid, pid, dev_a, "Nakupni seznam", "Mleko ", 1000);
    REQUIRE(create_u.ok());
    REQUIRE(alice.applyUpdate(cid, create_u.value()).ok());

    // Round-trip pres CBOR k Bobovi.
    auto cbor = encodeScratchpadPayload(create_u.value());
    REQUIRE(cbor.ok());
    auto dec = decodeScratchpadPayload(cbor.value(), dev_a, 1000);
    REQUIRE(dec.ok());
    REQUIRE(bob.applyUpdate(cid, dec.value()).ok());

    // Bob prejmenuje pad.
    auto rename_b = bob.makeRename(cid, pid, dev_b, "Vikendovy nakup", 2000);
    REQUIRE(rename_b.ok());
    REQUIRE(bob.applyUpdate(cid, rename_b.value()).ok());
    REQUIRE(alice.applyUpdate(cid, rename_b.value()).ok());

    CHECK(alice.findPad(cid, pid)->title == "Vikendovy nakup");
    CHECK(bob.findPad(cid, pid)->title == "Vikendovy nakup");

    // Alice opet prejmenuje pad.
    auto rename_a = alice.makeRename(cid, pid, dev_a, "Chata nakup", 3000);
    REQUIRE(rename_a.ok());
    REQUIRE(alice.applyUpdate(cid, rename_a.value()).ok());
    REQUIRE(bob.applyUpdate(cid, rename_a.value()).ok());

    CHECK(alice.findPad(cid, pid)->title == "Chata nakup");
    CHECK(bob.findPad(cid, pid)->title == "Chata nakup");
}

TEST_CASE("scratchpad: soubezny konflikt se shodnym parent_counter -> deterministicka shoda + revize") {
    ScratchpadEngine alice;
    ScratchpadEngine bob;
    const auto cid = convId(2);
    const auto pid = padId(7);
    const auto dev_a = dev(0x10);
    const auto dev_b = dev(0x20);   // dev_b > dev_a -> pri shode counteru vyhrava Bob

    auto init_u = alice.makeCreate(cid, pid, dev_a, "Poznamky", "Zaklad ", 1000);
    REQUIRE(init_u.ok());
    REQUIRE(alice.applyUpdate(cid, init_u.value()).ok());
    REQUIRE(bob.applyUpdate(cid, init_u.value()).ok());

    // Obe strany nezavisle upravi text ze stejne verze (parent_counter = 1, counter = 2).
    auto edit_a = alice.makeEdit(cid, pid, dev_a, "Zaklad od Alice ", 2000);
    auto edit_b = bob.makeEdit(cid, pid, dev_b, "Zaklad od Boba ", 2001);
    REQUIRE(edit_a.ok());
    REQUIRE(edit_b.ok());
    CHECK(edit_a.value().version.parent_counter == 1);
    CHECK(edit_b.value().version.parent_counter == 1);

    // Alice aplikuje nejdriv svou, pak Bobovu.
    REQUIRE(alice.applyUpdate(cid, edit_a.value()).ok());
    auto res_alice = alice.applyUpdate(cid, edit_b.value());
    REQUIRE(res_alice.ok());
    CHECK(res_alice.value().applied);
    CHECK(res_alice.value().conflict_detected);

    // Bob aplikuje nejdriv svou, pak Alicinu.
    REQUIRE(bob.applyUpdate(cid, edit_b.value()).ok());
    auto res_bob = bob.applyUpdate(cid, edit_a.value());
    REQUIRE(res_bob.ok());
    CHECK(!res_bob.value().applied);
    CHECK(res_bob.value().conflict_detected);

    // Obe strany maji naprosto IDENTICKY aktualni text (vyhral Bob).
    const auto* pad_a = alice.findPad(cid, pid);
    const auto* pad_b = bob.findPad(cid, pid);
    REQUIRE(pad_a != nullptr);
    REQUIRE(pad_b != nullptr);
    CHECK(pad_a->text == "Zaklad od Boba ");
    CHECK(pad_b->text == "Zaklad od Boba ");

    // Obe strany maji prepsanou verzi od Alice ulozenou v historii revizi s priznakem konfliktu!
    bool alice_saved_conflict = false;
    for (const auto& rev : pad_a->revisions) {
        if (rev.conflict_overwritten && rev.text == "Zaklad od Alice ") alice_saved_conflict = true;
    }
    bool bob_saved_conflict = false;
    for (const auto& rev : pad_b->revisions) {
        if (rev.conflict_overwritten && rev.text == "Zaklad od Alice ") bob_saved_conflict = true;
    }
    CHECK(alice_saved_conflict);
    CHECK(bob_saved_conflict);
}

TEST_CASE("scratchpad: stropy 32 padu, 64 KiB textu a kruhovy buffer 32 revizi") {
    ScratchpadEngine eng;
    const auto cid = convId(3);
    const auto dev_a = dev(0x01);

    // 1. Strop 32 padu na konverzaci.
    for (uint8_t i = 0; i < 32; ++i) {
        auto u = eng.makeCreate(cid, padId(i), dev_a, "Pad " + std::to_string(i), "text ", 1000 + i);
        REQUIRE(u.ok());
        REQUIRE(eng.applyUpdate(cid, u.value()).ok());
    }
    CHECK(eng.padCount(cid) == 32);
    auto over_limit = eng.makeCreate(cid, padId(32), dev_a, "Pad 33", "x ", 2000);
    CHECK(!over_limit.ok());

    // 2. Strop 48 KiB textu (vejde se do 1 ramce 65519 B).
    CHECK(kMaxPadTextBytes == 49152);
    const std::string max_text(kMaxPadTextBytes, 'a');
    auto ok_edit = eng.makeEdit(cid, padId(0), dev_a, max_text, 3000);
    REQUIRE(ok_edit.ok());
    REQUIRE(eng.applyUpdate(cid, ok_edit.value()).ok());

    const std::string too_big_text(kMaxPadTextBytes + 1, 'a');
    CHECK(!eng.makeEdit(cid, padId(0), dev_a, too_big_text, 3001).ok());

    // 3. Kruhovy buffer revizi nikdy neprekroci 32 polozek.
    for (int i = 0; i < 40; ++i) {
        auto e = eng.makeEdit(cid, padId(1), dev_a, "verze " + std::to_string(i) + " ", 4000 + static_cast<uint64_t>(i));
        REQUIRE(e.ok());
        REQUIRE(eng.applyUpdate(cid, e.value()).ok());
    }
    const auto* pad1 = eng.findPad(cid, padId(1));
    REQUIRE(pad1 != nullptr);
    CHECK(pad1->revisions.size() == kMaxPadRevisions);
}

TEST_CASE("scratchpad: per-field LWW konvergence Edit vs Rename a Edit vs Delete v obou poradich") {
    const auto cid = convId(9);
    const auto pid1 = padId(10);
    const auto pid2 = padId(11);
    const auto dev_a = dev(0x10);
    const auto dev_b = dev(0x20);

    // 1. Soubeh Edit vs Rename v obou poradich (Edit->Rename vs Rename->Edit).
    ScratchpadEngine left1, right1;
    auto create1 = left1.makeCreate(cid, pid1, dev_a, "Stary nazev", "Stary text ", 1000);
    REQUIRE(create1.ok());
    REQUIRE(left1.applyUpdate(cid, create1.value()).ok());
    REQUIRE(right1.applyUpdate(cid, create1.value()).ok());

    auto edit1   = left1.makeEdit(cid, pid1, dev_a, "Novy text ", 2000);
    auto rename1 = right1.makeRename(cid, pid1, dev_b, "Novy nazev", 2001);
    REQUIRE(edit1.ok());
    REQUIRE(rename1.ok());

    // Poradi A: Edit -> Rename
    REQUIRE(left1.applyUpdate(cid, edit1.value()).ok());
    REQUIRE(left1.applyUpdate(cid, rename1.value()).ok());
    // Poradi B: Rename -> Edit
    REQUIRE(right1.applyUpdate(cid, rename1.value()).ok());
    REQUIRE(right1.applyUpdate(cid, edit1.value()).ok());

    const auto* l1 = left1.findPad(cid, pid1);
    const auto* r1 = right1.findPad(cid, pid1);
    REQUIRE(l1 != nullptr);
    REQUIRE(r1 != nullptr);
    CHECK(l1->title == "Novy nazev");
    CHECK(r1->title == "Novy nazev");
    CHECK(l1->text == "Novy text ");
    CHECK(r1->text == "Novy text ");
    CHECK(l1->title_version == r1->title_version);
    CHECK(l1->text_version == r1->text_version);
    CHECK(l1->version == r1->version);

    // 2. Soubeh Edit vs Delete v obou poradich (Edit->Delete vs Delete->Edit).
    ScratchpadEngine left2, right2;
    auto create2 = left2.makeCreate(cid, pid2, dev_a, "Pad", "Obsah ", 1000);
    REQUIRE(create2.ok());
    REQUIRE(left2.applyUpdate(cid, create2.value()).ok());
    REQUIRE(right2.applyUpdate(cid, create2.value()).ok());

    auto edit2 = left2.makeEdit(cid, pid2, dev_a, "Upraveny obsah ", 2000);
    auto del2  = right2.makeDelete(cid, pid2, dev_b, 2001);
    REQUIRE(edit2.ok());
    REQUIRE(del2.ok());

    REQUIRE(left2.applyUpdate(cid, edit2.value()).ok());
    REQUIRE(left2.applyUpdate(cid, del2.value()).ok());

    REQUIRE(right2.applyUpdate(cid, del2.value()).ok());
    REQUIRE(right2.applyUpdate(cid, edit2.value()).ok());

    const auto* l2 = left2.findPad(cid, pid2);
    const auto* r2 = right2.findPad(cid, pid2);
    REQUIRE(l2 != nullptr);
    REQUIRE(r2 != nullptr);
    CHECK(l2->deleted == true);
    CHECK(r2->deleted == true);
    CHECK(l2->text == "Upraveny obsah ");
    CHECK(r2->text == "Upraveny obsah ");
    CHECK(l2->deleted_version == r2->deleted_version);
    CHECK(l2->text_version == r2->text_version);
    CHECK(l2->version == r2->version);
}

TEST_CASE("scratchpad: L-20 ochrana proti Lamport clock poisoning (skok max +1024)") {
    ScratchpadEngine eng;
    const auto cid   = convId(0x44);
    const auto pid   = padId(0x01);
    const auto dev_a = dev(0x10);
    const auto dev_b = dev(0x20);

    // 1. Create od utocnika se skokem > 1024 musi selhat.
    ScratchpadUpdate poisoned_create;
    poisoned_create.op = ScratchpadOp::Create;
    poisoned_create.pad_id = pid;
    poisoned_create.version = LamportVersion{1025, 0, dev_b};
    poisoned_create.title = "Poison";
    poisoned_create.text = "x ";
    poisoned_create.updated_at_ms = 1000;
    auto bad_create_res = eng.applyUpdate(cid, poisoned_create);
    CHECK(!bad_create_res.ok());
    CHECK(bad_create_res.error().code == ErrorCode::InvalidArgument);
    CHECK(eng.findPad(cid, pid) == nullptr);

    // 2. Platne lokalni vytvoreni (counter == 1).
    auto create_ok = eng.makeCreate(cid, pid, dev_a, "Poznamky", "Prvni ", 1000);
    REQUIRE(create_ok.ok());
    REQUIRE(eng.applyUpdate(cid, create_ok.value()).ok());
    REQUIRE(eng.findPad(cid, pid)->version.counter == 1);

    // 3. Skok presne o +1024 (1 -> 1025) je povoleny (offline davka editaci).
    ScratchpadUpdate boundary_jump;
    boundary_jump.op = ScratchpadOp::Edit;
    boundary_jump.pad_id = pid;
    boundary_jump.version = LamportVersion{1 + kMaxScratchpadLamportJump, 1, dev_b};
    boundary_jump.text = "Po offline davce ";
    boundary_jump.updated_at_ms = 2000;
    REQUIRE(eng.applyUpdate(cid, boundary_jump).ok());
    CHECK(eng.findPad(cid, pid)->version.counter == 1025);

    // 4. Skok o +1025 (1025 -> 2050) i UINT64_MAX / kMaxSeqV2 clock poisoning MUSI byt odmitnut!
    for (const uint64_t bad_counter : {
             uint64_t{1025} + kMaxScratchpadLamportJump + 1,
             kMaxSeqV2,
             UINT64_MAX,
         }) {
        ScratchpadUpdate poison;
        poison.op = ScratchpadOp::Edit;
        poison.pad_id = pid;
        poison.version = LamportVersion{bad_counter, 1025, dev_b};
        poison.text = "Otraveny pad ";
        poison.updated_at_ms = 3000;
        auto res = eng.applyUpdate(cid, poison);
        CHECK(!res.ok());
        CHECK(res.error().code == ErrorCode::InvalidArgument);
    }

    // 5. Pad zustava plne editovatelny (counter == 1026).
    auto next_edit = eng.makeEdit(cid, pid, dev_a, "Cisty dalsi zaznam ", 4000);
    REQUIRE(next_edit.ok());
    CHECK(next_edit.value().version.counter == 1026);
    REQUIRE(eng.applyUpdate(cid, next_edit.value()).ok());
    CHECK(eng.findPad(cid, pid)->text == "Cisty dalsi zaznam ");
}
