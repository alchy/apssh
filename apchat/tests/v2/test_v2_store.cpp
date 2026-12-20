// @component apchat-tests
// @purpose   Unit testy uloziste apchat_store_v2: zero-plaintext na disku, detekce manipulace (DB i blob), strankovani historyPage, atributy kontaktu + viditelnost, navazovatelny BlobStoreV2, readAt, reminders PK, 3 LWW scratchpad citace a VFS journal header.
// @depends   core, crypto, ap_codec, ap_secure, apchat_store_v2
// @thread    test
#include <apchat/v2/store.h>
#include <apchat/v2/vfs_aead.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

using namespace apchat::v2;
using ithaca::ap::codec::CborValue;
namespace fs = std::filesystem;

namespace {

std::atomic<uint64_t> g_tmp_seq{1};

struct TempDir {
    fs::path path;
    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_v2_store_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

template <size_t N>
std::array<uint8_t, N> filled(uint8_t v) {
    std::array<uint8_t, N> a{};
    a.fill(v);
    return a;
}

ithaca::crypto::SecretBytes makeMasterKey(uint8_t seed = 0x5A) {
    std::array<uint8_t, 32> raw{};
    for (size_t i = 0; i < raw.size(); ++i) {
        raw[i] = static_cast<uint8_t>(seed ^ (i * 17 + 3));
    }
    return ithaca::crypto::SecretBytes(raw);
}

std::vector<uint8_t> readAllBytes(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    REQUIRE(ifs.good());
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

bool containsNeedle(const std::vector<uint8_t>& haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    const auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end());
    return it != haystack.end();
}

void flipByteInFile(const fs::path& p, size_t offset) {
    std::vector<uint8_t> data = readAllBytes(p);
    REQUIRE(offset < data.size());
    data[offset] ^= 0x01u;
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    REQUIRE(ofs.good());
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    ofs.flush();
    REQUIRE(ofs.good());
}

MessageFrameV2 makeMessage(const ConversationId& conv_id, const DeviceId& dev_id, uint64_t seq,
                           uint64_t sent_at_ms, std::string_view text) {
    CborValue payload = CborValue::map();
    payload.set("text", CborValue::text(std::string(text)));

    MessageFrameV2 msg;
    msg.conversation_id  = conv_id;
    msg.origin_device_id = dev_id;
    msg.stream           = filled<8>(0x01);
    msg.seq              = seq;
    msg.sent_at_ms       = sent_at_ms;
    msg.kind             = "text.1";
    msg.roster_ver       = 0;
    msg.payload_cbor     = ithaca::ap::codec::encodeCbor(payload);
    msg.sig              = filled<64>(0xAB);
    return msg;
}

}  // namespace

TEST_CASE("v2 store: zero-plaintext na disku (DB, kontakty, atributy i blobs)") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "apchat.db").string();
    const auto key = makeMasterKey(0x11);

    const std::string secret_msg  = "SUPER_SECRET_MSG_TOKEN_9F8E7D6C5B4A";
    const std::string secret_name = "SUPER_SECRET_CONTACT_NAME_1A2B3C4D";
    const std::string secret_attr = "SUPER_SECRET_CUSTOM_ATTR_VALUE_778899";
    const std::string secret_blob = "SUPER_SECRET_BLOB_PAYLOAD_XYZ123456789";

    {
        auto store_res = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();

        const ConversationId conv_id = filled<16>(0x01);
        ConversationRecord conv;
        conv.conv_id = conv_id;
        conv.kind    = ConversationKindV2::Contact;
        conv.title   = "Tajna konverzace";
        REQUIRE(store.upsertConversation(conv).ok());

        const MessageFrameV2 msg = makeMessage(conv_id, filled<32>(0x02), 1, 1734600001000ull, secret_msg);
        auto ins_res = store.appendMessage(msg, 1734600001500ull);
        REQUIRE(ins_res.ok());
        CHECK(ins_res.value() == true);

        ContactRecord c;
        c.user_fp      = filled<32>(0x03);
        c.display_name = secret_name;
        REQUIRE(store.upsertContact(c).ok());

        REQUIRE(store.defineContactAttr(ContactAttrDef{"note_secret", "Tajna poznamka", "text", 1}).ok());
        REQUIRE(store.setContactAttrValue(c.user_fp, "note_secret", secret_attr).ok());

        auto blob_res = BlobStoreV2::open(tmp.path.string(), key.clone());
        REQUIRE(blob_res.ok());
        auto& blobs = *blob_res.value();

        const BlobId blob_id = filled<32>(0x04);
        std::vector<uint8_t> blob_bytes(secret_blob.begin(), secret_blob.end());
        auto sha_res = ithaca::crypto::sha256(blob_bytes);
        REQUIRE(sha_res.ok());
        REQUIRE(blobs.writeChunk(blob_id, 0, blob_bytes, true).ok());
        REQUIRE(blobs.finalizeBlob(blob_id, sha_res.value()).ok());
    }

    // Overeni fyzicke velikosti DB (nasobek 4124 B) a projiti VSECH souboru ve slozce po bajtech.
    const uint64_t db_phys_size = fs::file_size(db_path);
    CHECK(db_phys_size > 0);
    CHECK((db_phys_size % kDbEncryptedPageBytes) == 0);

    size_t files_checked = 0;
    for (const auto& entry : fs::recursive_directory_iterator(tmp.path)) {
        if (!entry.is_regular_file()) continue;
        ++files_checked;
        const std::vector<uint8_t> raw = readAllBytes(entry.path());
        CHECK_FALSE(containsNeedle(raw, secret_msg));
        CHECK_FALSE(containsNeedle(raw, secret_name));
        CHECK_FALSE(containsNeedle(raw, secret_attr));
        CHECK_FALSE(containsNeedle(raw, secret_blob));
    }
    CHECK(files_checked >= 2);  // apchat.db + .blob
}

TEST_CASE("v2 store: detekce manipulace (tamper) 1 bajtu v DB i v .blob souboru") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "apchat.db").string();
    const auto key = makeMasterKey(0x22);
    const ConversationId conv_id = filled<16>(0x10);
    const BlobId blob_id         = filled<32>(0x20);

    {
        auto store_res = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();
        REQUIRE(store.appendMessage(makeMessage(conv_id, filled<32>(0x11), 1, 1000, "integrity-check"), 1001).ok());

        auto blob_res = BlobStoreV2::open(tmp.path.string(), key.clone());
        REQUIRE(blob_res.ok());
        auto& blobs = *blob_res.value();
        const std::vector<uint8_t> payload(2048, 0x77);
        auto sha_res = ithaca::crypto::sha256(payload);
        REQUIRE(sha_res.ok());
        REQUIRE(blobs.writeChunk(blob_id, 0, payload, true).ok());
        REQUIRE(blobs.finalizeBlob(blob_id, sha_res.value()).ok());
    }

    // 1. Manipulace 1 bajtu v DB souboru (stranka 0 -> okamzite selhani pri otevreni).
    flipByteInFile(db_path, 42);
    {
        auto reopened = ChatStoreV2::open(db_path, key.clone());
        REQUIRE_FALSE(reopened.ok());
        CHECK(reopened.error().code == ErrorCode::VerificationFailed);
    }

    // 2. Manipulace 1 bajtu v .blob souboru -> readAt() musi selhat chybou integrity.
    fs::path blob_file;
    for (const auto& entry : fs::directory_iterator(tmp.path / "blobs")) {
        if (entry.path().extension() == ".blob") {
            blob_file = entry.path();
            break;
        }
    }
    REQUIRE_FALSE(blob_file.empty());
    flipByteInFile(blob_file, 100);

    auto blob_res = BlobStoreV2::open(tmp.path.string(), key.clone());
    REQUIRE(blob_res.ok());
    std::vector<uint8_t> out(256);
    auto read_res = blob_res.value()->readAt(blob_id, 0, out);
    REQUIRE_FALSE(read_res.ok());
    CHECK(read_res.error().code == ErrorCode::VerificationFailed);
}

TEST_CASE("v2 store: strankovani historyPage (150 zprav po 25 od konce bez duplicit a der)") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "history.db").string();
    auto store_res = ChatStoreV2::open(db_path, makeMasterKey(0x33));
    REQUIRE(store_res.ok());
    auto& store = *store_res.value();

    const ConversationId conv_id = filled<16>(0xAA);
    const DeviceId dev_a         = filled<32>(0x01);
    const DeviceId dev_b         = filled<32>(0x02);

    // Vlozime 150 zprav (cast ma i shodne sent_at_ms pro test tiebreakeru).
    for (uint64_t i = 1; i <= 150; ++i) {
        const DeviceId& dev = (i % 2 == 0) ? dev_a : dev_b;
        const uint64_t ts   = 1734600000000ull + (i / 3) * 1000ull;
        auto ins = store.appendMessage(makeMessage(conv_id, dev, i, ts, "msg #" + std::to_string(i)), ts + 5);
        REQUIRE(ins.ok());
        CHECK(ins.value() == true);
    }

    // Idempotence: stejne (conv_id, origin_device_id, stream, seq) vrati false.
    auto dup = store.appendMessage(makeMessage(conv_id, dev_b, 1, 1734600000000ull, "dup"), 1734600000005ull);
    REQUIRE(dup.ok());
    CHECK(dup.value() == false);

    // Nacteme stranky po 25 od konce.
    std::optional<MessageCursor> cursor;
    std::set<uint64_t> seen_seqs;
    size_t pages = 0;
    uint64_t prev_ts = std::numeric_limits<uint64_t>::max();

    while (true) {
        auto page_res = store.historyPage(conv_id, 25, cursor);
        REQUIRE(page_res.ok());
        const auto& page = page_res.value();
        ++pages;
        CHECK(page.messages.size() == 25);

        for (const auto& m : page.messages) {
            CHECK(m.frame.sent_at_ms <= prev_ts);
            prev_ts = m.frame.sent_at_ms;
            CHECK(seen_seqs.insert(m.frame.seq).second);  // zadna duplicita
        }

        if (!page.has_more) {
            CHECK_FALSE(page.next_cursor.has_value());
            break;
        }
        REQUIRE(page.next_cursor.has_value());
        cursor = page.next_cursor;
    }

    CHECK(pages == 6);
    CHECK(seen_seqs.size() == 150);
    for (uint64_t i = 1; i <= 150; ++i) {
        CHECK(seen_seqs.count(i) == 1);
    }
}

TEST_CASE("v2 store: vlastni atributy adresare + per-contact viditelnost + onBackground/onForeground") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "contacts.db").string();
    auto store_res = ChatStoreV2::open(db_path, makeMasterKey(0x44));
    REQUIRE(store_res.ok());
    auto& store = *store_res.value();

    const UserFp alice_fp = filled<32>(0xA1);
    ContactRecord alice;
    alice.user_fp       = alice_fp;
    alice.display_name  = "Alice";
    alice.notify_online = true;
    alice.last_seen_ms  = 1734600000000ull;
    REQUIRE(store.upsertContact(alice).ok());

    // Vychozi viditelnost je visible.
    auto got = store.getContact(alice_fp);
    REQUIRE(got.ok());
    REQUIRE(got.value().has_value());
    CHECK(got.value()->visibility == ContactVisibility::Visible);
    CHECK(got.value()->notify_online == true);

    // Prepni na invisible a nastav vlastni atributy.
    REQUIRE(store.setContactVisibility(alice_fp, ContactVisibility::Invisible).ok());
    REQUIRE(store.defineContactAttr(ContactAttrDef{"org", "Organizace", "text", 1}).ok());
    REQUIRE(store.defineContactAttr(ContactAttrDef{"phone", "Telefon", "tel", 2}).ok());
    REQUIRE(store.setContactAttrValue(alice_fp, "org", "Ithaca Labs").ok());
    REQUIRE(store.setContactAttrValue(alice_fp, "phone", "+420 777 123 456").ok());

    // Otestuj onBackground() -> zavreni DB deskriptoru a znovuotevreni v onForeground().
    REQUIRE(store.onBackground().ok());
    CHECK_FALSE(store.isOpen());
    CHECK_FALSE(store.getContact(alice_fp).ok());  // zavreno -> Busy

    REQUIRE(store.onForeground().ok());
    CHECK(store.isOpen());

    auto got2 = store.getContact(alice_fp);
    REQUIRE(got2.ok());
    REQUIRE(got2.value().has_value());
    CHECK(got2.value()->visibility == ContactVisibility::Invisible);

    auto attrs = store.getContactAttrValues(alice_fp);
    REQUIRE(attrs.ok());
    REQUIRE(attrs.value().size() == 2);
    CHECK(attrs.value()[0] == ContactAttrValue{"org", "Ithaca Labs"});
    CHECK(attrs.value()[1] == ContactAttrValue{"phone", "+420 777 123 456"});
}

TEST_CASE("v2 store: navazovatelny BlobStoreV2 (120 KiB po 48 KiB, SHA-256 a readAt napric bloky)") {
    TempDir tmp;
    const auto key       = makeMasterKey(0x55);
    const BlobId blob_id = filled<32>(0xBB);

    // Pripravime 120 KiB (122880 B) deterministickych dat.
    constexpr size_t kTotalSize = 120 * 1024;
    std::vector<uint8_t> original(kTotalSize);
    for (size_t i = 0; i < kTotalSize; ++i) {
        original[i] = static_cast<uint8_t>((i * 131 + (i >> 8) * 17) & 0xFFu);
    }
    auto sha_res = ithaca::crypto::sha256(original);
    REQUIRE(sha_res.ok());
    const auto expected_sha = sha_res.value();

    // Faze 1: zapis prvnich 2 bloku (2 * 48 KiB = 98304 B), pak "preruseni" (zavreni BlobStoreV2).
    {
        auto bs_res = BlobStoreV2::open(tmp.path.string(), key.clone());
        REQUIRE(bs_res.ok());
        auto& bs = *bs_res.value();

        REQUIRE(bs.writeChunk(blob_id, 0, ByteView(original.data(), kBlobChunkPlainBytes), false).ok());
        REQUIRE(bs.writeChunk(blob_id, kBlobChunkPlainBytes,
                              ByteView(original.data() + kBlobChunkPlainBytes, kBlobChunkPlainBytes), false).ok());

        auto part_sz = bs.partPlainSize(blob_id);
        REQUIRE(part_sz.ok());
        CHECK(part_sz.value() == 2 * kBlobChunkPlainBytes);
        CHECK_FALSE(bs.hasBlob(blob_id));
    }

    // Faze 2: znovuotevreni, navazani zbyvajicich 24576 B (is_final = true).
    auto bs_res = BlobStoreV2::open(tmp.path.string(), key.clone());
    REQUIRE(bs_res.ok());
    auto& bs = *bs_res.value();

    auto resumed_sz = bs.partPlainSize(blob_id);
    REQUIRE(resumed_sz.ok());
    REQUIRE(resumed_sz.value() == 2 * kBlobChunkPlainBytes);

    const size_t tail_len = kTotalSize - 2 * kBlobChunkPlainBytes;
    REQUIRE(bs.writeChunk(blob_id, 2 * kBlobChunkPlainBytes,
                          ByteView(original.data() + 2 * kBlobChunkPlainBytes, tail_len), true).ok());

    // Odmitnuti spatneho SHA-256.
    auto wrong_sha = expected_sha;
    wrong_sha[0] ^= 0xFFu;
    auto bad_fin = bs.finalizeBlob(blob_id, wrong_sha);
    REQUIRE_FALSE(bad_fin.ok());
    CHECK(bad_fin.code == ErrorCode::VerificationFailed);
    CHECK_FALSE(bs.hasBlob(blob_id));

    // Prijmuti spravneho SHA-256 -> atomicky rename(.part -> .blob).
    REQUIRE(bs.finalizeBlob(blob_id, expected_sha).ok());
    CHECK(bs.hasBlob(blob_id));

    auto final_sz = bs.blobPlainSize(blob_id);
    REQUIRE(final_sz.ok());
    CHECK(final_sz.value() == kTotalSize);

    // Random-access cteni: (1) presne dle zadani offset=50000, len=10000; (2) napric hranici bloku 0->1 a 1->2.
    const std::pair<uint64_t, size_t> slices[] = {
        {50000, 10000},
        {45000, 10000},  // preklenuje hranici 49152
        {95000, 10000},  // preklenuje hranici 98304
        {0, 64},
        {kTotalSize - 100, 200},  // cteni za konec vrati jen 100 B
    };
    for (const auto& [off, len] : slices) {
        std::vector<uint8_t> buf(len, 0);
        auto n_res = bs.readAt(blob_id, off, buf);
        REQUIRE(n_res.ok());
        const size_t expected_n = static_cast<size_t>(std::min<uint64_t>(len, kTotalSize - off));
        CHECK(n_res.value() == expected_n);
        CHECK(std::memcmp(buf.data(), original.data() + off, expected_n) == 0);
    }
}

TEST_CASE("v2 store: kvoty, scratchpad kruhovy buffer 32 revizi a group_roster_history") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "extra.db").string();

    StoreQuotaConfig quota;
    quota.max_bytes_per_author = 400;
    quota.max_bytes_per_conv   = 1000;
    quota.max_bytes_total      = 2000;

    auto store_res = ChatStoreV2::open(db_path, makeMasterKey(0x66), quota);
    REQUIRE(store_res.ok());
    auto& store = *store_res.value();

    const ConversationId conv_id = filled<16>(0xCC);
    const DeviceId dev_id        = filled<32>(0xDD);

    // Prvni zprava se vejde, druha prekroci autorskou kvotu 400 B.
    auto r1 = store.appendMessage(makeMessage(conv_id, dev_id, 1, 1000, std::string(150, 'a')), 1001);
    REQUIRE(r1.ok());
    CHECK(r1.value() == true);

    auto r2 = store.appendMessage(makeMessage(conv_id, dev_id, 2, 2000, std::string(200, 'b')), 2001);
    REQUIRE_FALSE(r2.ok());
    CHECK(r2.error().code == ErrorCode::Busy);

    // Kruhovy buffer revizi scratchpadu (max 32).
    const PadId pad_id = filled<16>(0xEE);
    for (uint64_t v = 1; v <= 40; ++v) {
        ScratchpadRevisionRecord rev;
        rev.conv_id                  = conv_id;
        rev.pad_id                   = pad_id;
        rev.version.counter          = v;
        rev.version.parent_counter   = v - 1;
        rev.version.origin_device_id = dev_id;
        rev.title                    = "Pad";
        rev.text                     = "rev " + std::to_string(v);
        rev.updated_at_ms            = 1000 + v;
        rev.is_conflict_backup       = (v == 40);
        REQUIRE(store.appendScratchpadRevision(rev).ok());
    }
    auto revs = store.listScratchpadRevisions(conv_id, pad_id);
    REQUIRE(revs.ok());
    CHECK(revs.value().size() == kMaxPadRevisions);
    CHECK(revs.value().front().version.counter == 40);
    CHECK(revs.value().front().is_conflict_backup == true);
    CHECK(revs.value().back().version.counter == 9);

    // Group roster history round-trip.
    auto admin_keys_res = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(admin_keys_res.ok());
    auto& admin_keys = *admin_keys_res.value();
    auto admin_fp_res = ithaca::ap::secure::userKeyFingerprint(admin_keys.signingPublicKey());
    REQUIRE(admin_fp_res.ok());

    GroupRosterPayload roster;
    roster.group_id      = filled<16>(0x77);
    roster.version       = 1;
    roster.name          = "Tym v2";
    roster.admin_user_fp = admin_fp_res.value();
    roster.members.push_back(GroupMember{roster.admin_user_fp, admin_keys.signingPublicKey(), GroupRole::Admin});
    REQUIRE(signGroupRoster(roster, admin_keys).ok());

    REQUIRE(store.saveGroupRoster(roster, 1734600009000ull).ok());
    auto grp = store.getGroup(roster.group_id);
    REQUIRE(grp.ok());
    REQUIRE(grp.value().has_value());
    CHECK(grp.value()->latest_version == 1);
    CHECK(grp.value()->name == "Tym v2");

    auto loaded_roster = store.getGroupRoster(roster.group_id, 1);
    REQUIRE(loaded_roster.ok());
    REQUIRE(loaded_roster.value().has_value());
    CHECK(*loaded_roster.value() == roster);
}

TEST_CASE("v2 store: REV-CRIT-10 reminders PK (conversation_id, id), 3 LWW scratchpad citace, limit historyPage<=1000 a sanitizovana chyba") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "rev_crit_10.db").string();
    const auto key = makeMasterKey(0x78);

    const ConversationId conv_a = filled<16>(0xA1);
    const ConversationId conv_b = filled<16>(0xB2);
    const ReminderId shared_rem_id = filled<16>(0x99);
    const PadId pad_id = filled<16>(0x55);

    {
        auto store_res = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();

        // 1. Stejne reminder_id ve dvou ruznych konverzacich NESMI kolidovat ani se prepsat!
        StoredReminderRecord r_a;
        r_a.conv_id              = conv_a;
        r_a.reminder.reminder_id = shared_rem_id;
        r_a.reminder.text        = "Pripominka v konverzaci A";
        r_a.reminder.fire_at_ms  = 1700001000000ull;
        r_a.reminder.state       = ReminderState::Pending;
        REQUIRE(store.upsertReminder(r_a).ok());

        StoredReminderRecord r_b;
        r_b.conv_id              = conv_b;
        r_b.reminder.reminder_id = shared_rem_id;
        r_b.reminder.text        = "Pripominka v konverzaci B";
        r_b.reminder.fire_at_ms  = 1700002000000ull;
        r_b.reminder.state       = ReminderState::Accepted;
        REQUIRE(store.upsertReminder(r_b).ok());

        // 2. Scratchpad: vsechny 3 nezavisle LWW LamportVersion citace (title, body/text, checklist/deleted) se ulozi bez zplosteni!
        ScratchpadRecord pad;
        pad.conv_id                          = conv_a;
        pad.pad_id                           = pad_id;
        pad.title                            = "Titulek v3";
        pad.text                             = "Telo v7";
        pad.deleted                          = false;
        pad.updated_at_ms                    = 1700003000000ull;
        pad.version                          = LamportVersion{7, 6, filled<32>(0x07)};
        pad.title_version                    = LamportVersion{3, 2, filled<32>(0x03)};
        pad.text_version                     = LamportVersion{7, 6, filled<32>(0x07)};
        pad.deleted_version                  = LamportVersion{1, 0, filled<32>(0x01)};
        REQUIRE(store.upsertScratchpad(pad).ok());

        // 3. historyPage limit > 1000 se bezpecne zastropuje pred alokaci.
        auto capped = store.historyPage(conv_a, 1000000);
        REQUIRE(capped.ok());
        CHECK(capped.value().messages.empty());
    }

    // Znovuotevreni DB a kontrola nactenych hodnot.
    {
        auto store_res = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();

        auto all_rems = store.listReminders();
        REQUIRE(all_rems.ok());
        REQUIRE(all_rems.value().size() == 2);

        auto rems_a = store.listReminders(conv_a);
        auto rems_b = store.listReminders(conv_b);
        REQUIRE(rems_a.ok());
        REQUIRE(rems_b.ok());
        REQUIRE(rems_a.value().size() == 1);
        REQUIRE(rems_b.value().size() == 1);
        CHECK(rems_a.value()[0].reminder.text == "Pripominka v konverzaci A");
        CHECK(rems_b.value()[0].reminder.text == "Pripominka v konverzaci B");

        auto got_pad = store.getScratchpad(conv_a, pad_id);
        REQUIRE(got_pad.ok());
        REQUIRE(got_pad.value().has_value());
        CHECK(got_pad.value()->title_version == (LamportVersion{3, 2, filled<32>(0x03)}));
        CHECK(got_pad.value()->text_version == (LamportVersion{7, 6, filled<32>(0x07)}));
        CHECK(got_pad.value()->deleted_version == (LamportVersion{1, 0, filled<32>(0x01)}));
    }

    // 4. Sanitizace SQLite chyby: zadna cesta k souboru ve zpravach pri selhani otevreni!
    auto bad_open = ChatStoreV2::open(tmp.path.string(), key.clone());
    CHECK_FALSE(bad_open.ok());
    CHECK(bad_open.error().message.find(tmp.path.filename().string()) == std::string::npos);
}

TEST_CASE("v2 store: M-07 AeadVfs zotaveni z nezarovnaneho crash-tail fragmentu vs fail-closed pri zkraceni potvrdzene stranky") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "crash_tail.db").string();
    const auto key            = makeMasterKey(0x91);
    const ConversationId conv = filled<16>(0x41);
    const DeviceId dev        = filled<32>(0x42);

    uint64_t clean_phys_size = 0;
    {
        auto store_res = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();
        ConversationRecord conv_rec;
        conv_rec.conv_id = conv;
        conv_rec.kind    = ConversationKindV2::Contact;
        conv_rec.title   = "CrashTailConv";
        REQUIRE(store.upsertConversation(conv_rec).ok());
        for (uint64_t seq = 1; seq <= 12; ++seq) {
            auto ins = store.appendMessage(makeMessage(conv, dev, seq, 1700000000000ull + seq,
                                                       "committed msg #" + std::to_string(seq)),
                                           1700000005000ull + seq, true);
            REQUIRE(ins.ok());
            CHECK(ins.value() == true);
        }
    }
    clean_phys_size = fs::file_size(db_path);
    REQUIRE(clean_phys_size >= kDbEncryptedPageBytes);
    REQUIRE((clean_phys_size % kDbEncryptedPageBytes) == 0);

    // 1. Simulace padu pred xSync: pripojime 137 bajtu nekompletni AEAD stranky na konec DB.
    {
        std::ofstream ofs(db_path, std::ios::binary | std::ios::app);
        REQUIRE(ofs.good());
        std::vector<uint8_t> torn_tail(137, 0xE5);
        ofs.write(reinterpret_cast<const char*>(torn_tail.data()), static_cast<std::streamsize>(torn_tail.size()));
        ofs.flush();
    }
    REQUIRE(fs::file_size(db_path) == clean_phys_size + 137);

    // Znovuotevreni MUSI uspet, ostrihnout roztrzeny 137B ocas a zachovat vsech 12 potvrzenych zprav!
    {
        auto reopened = ChatStoreV2::open(db_path, key.clone());
        REQUIRE(reopened.ok());
        CHECK(fs::file_size(db_path) == clean_phys_size);
        auto page = reopened.value()->historyPage(conv, 50);
        REQUIRE(page.ok());
        CHECK(page.value().messages.size() == 12);
        auto c = reopened.value()->getConversation(conv);
        REQUIRE(c.ok());
        REQUIRE(c.value().has_value());
        CHECK(c.value()->unread_count == 12);
    }

    // 2. Zkraceni DO posledni potvrdzene stranky (clean_phys_size - 100) MUSI selhat fail-closed!
    fs::resize_file(db_path, clean_phys_size - 100);
    {
        auto damaged = ChatStoreV2::open(db_path, key.clone());
        CHECK_FALSE(damaged.ok());
        CHECK(damaged.error().code == ErrorCode::VerificationFailed);
    }
}

TEST_CASE("v2 store: M-09 prirustkove citace, L-16 atomicky rollback applyGroupRosterAtomic a L-17 kvoty peer_have/contact_devices") {
    TempDir tmp;
    const std::string db_path = (tmp.path / "counters_quotas.db").string();
    const auto key            = makeMasterKey(0xA7);

    StoreQuotaConfig quota;
    quota.max_bytes_per_author = 600;
    quota.max_bytes_per_conv   = 600;
    quota.max_bytes_total      = 600;

    const ConversationId conv = filled<16>(0x51);
    const DeviceId dev        = filled<32>(0x52);

    // 1. M-09: unread_count a prirustkova kvota se zachova i po zavreni a znovuotevreni DB.
    {
        auto store_res = ChatStoreV2::open(db_path, key.clone(), quota);
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();
        ConversationRecord conv_rec;
        conv_rec.conv_id = conv;
        conv_rec.kind    = ConversationKindV2::Contact;
        conv_rec.title   = "QuotaConv";
        REQUIRE(store.upsertConversation(conv_rec).ok());

        REQUIRE(store.appendMessage(makeMessage(conv, dev, 1, 1000, std::string(120, 'x')), 1001, true).value() == true);
        REQUIRE(store.appendMessage(makeMessage(conv, dev, 2, 1002, std::string(120, 'y')), 1003, true).value() == true);
        // Duplicitni zprava nesmi zvysit unread_count.
        REQUIRE(store.appendMessage(makeMessage(conv, dev, 2, 1002, std::string(120, 'y')), 1004, true).value() == false);

        auto c = store.getConversation(conv);
        REQUIRE(c.ok());
        REQUIRE(c.value().has_value());
        CHECK(c.value()->unread_count == 2);

        REQUIRE(store.markConversationRead(conv).ok());
        CHECK(store.getConversation(conv).value()->unread_count == 0);
    }

    // Po znovuotevreni musi prirustkova tabulka store_totals/conv_usage stale vynucovat limit 600 B!
    {
        auto store_res = ChatStoreV2::open(db_path, key.clone(), quota);
        REQUIRE(store_res.ok());
        auto& store = *store_res.value();

        auto over = store.appendMessage(makeMessage(conv, dev, 3, 2000, std::string(350, 'z')), 2001, true);
        CHECK_FALSE(over.ok());
        CHECK(over.error().code == ErrorCode::Busy);

        // 2. L-16: applyGroupRosterAtomic — kdyz vlozeni doprovodne zpravy selze na kvote,
        // NESMI zustat zapsany novy radek v tabulkach groups / group_roster_history!
        auto admin_keys_res = ithaca::crypto::SoftwareDeviceKeys::generate();
        REQUIRE(admin_keys_res.ok());
        auto& admin_keys = *admin_keys_res.value();
        const UserFp admin_fp = ithaca::ap::secure::userKeyFingerprint(admin_keys.signingPublicKey()).take();

        const ConversationId gid = filled<16>(0x88);
        GroupRosterPayload roster;
        roster.group_id      = gid;
        roster.version       = 1;
        roster.name          = "AtomicRollbackGroup";
        roster.admin_user_fp = admin_fp;
        roster.members.push_back(GroupMember{admin_fp, admin_keys.signingPublicKey(), GroupRole::Admin});
        REQUIRE(signGroupRoster(roster, admin_keys).ok());

        ConversationRecord gconv;
        gconv.conv_id = gid;
        gconv.kind    = ConversationKindV2::Group;
        gconv.title   = roster.name;

        MessageFrameV2 huge_roster_msg = makeMessage(gid, dev, 1, 3000, std::string(500, 'R'));
        huge_roster_msg.kind = "group_roster.1";

        auto atomic_fail = store.applyGroupRosterAtomic(roster, gconv, huge_roster_msg, 3000, false);
        CHECK_FALSE(atomic_fail.ok());
        CHECK(atomic_fail.error().code == ErrorCode::Busy);

        auto grp_after = store.getGroup(gid);
        REQUIRE(grp_after.ok());
        CHECK_FALSE(grp_after.value().has_value());

        // 3. L-17: Kvota peer_have (max 64 streamu na jednoho peera v konverzaci) a contact_devices (max 64).
        const DeviceId peer_dev = filled<32>(0x61);
        for (size_t i = 0; i < kMaxPeerHaveStreamsPerPeer; ++i) {
            PeerHaveRecord ph;
            ph.peer_device_id   = peer_dev;
            ph.origin_device_id = dev;
            ph.stream.fill(0);
            ph.stream[0] = static_cast<uint8_t>(i);
            ph.have_seq  = i + 1;
            REQUIRE(store.upsertPeerHave(conv, ph).ok());
        }
        // Aktualizace existujiciho streamu #0 projde.
        {
            PeerHaveRecord ph_upd;
            ph_upd.peer_device_id   = peer_dev;
            ph_upd.origin_device_id = dev;
            ph_upd.stream.fill(0);
            ph_upd.have_seq = 99;
            CHECK(store.upsertPeerHave(conv, ph_upd).ok());
        }
        // 65. novy stream pro tehoz peera musi selhat s Busy!
        {
            PeerHaveRecord ph_over;
            ph_over.peer_device_id   = peer_dev;
            ph_over.origin_device_id = dev;
            ph_over.stream.fill(0xFE);
            ph_over.have_seq = 1;
            auto st = store.upsertPeerHave(conv, ph_over);
            CHECK_FALSE(st.ok());
            CHECK(st.code == ErrorCode::Busy);
        }

        // L-17: setContactDevices max 64 zarizeni na kontakt.
        const UserFp cfp = filled<32>(0x71);
        ContactRecord crec;
        crec.user_fp      = cfp;
        crec.display_name = "Contact71";
        REQUIRE(store.upsertContact(crec).ok());
        std::vector<ContactDeviceRecord> devs65;
        devs65.reserve(kMaxDevicesPerContact + 1);
        for (size_t i = 0; i < kMaxDevicesPerContact + 1; ++i) {
            ContactDeviceRecord cdr;
            cdr.user_fp = cfp;
            cdr.device_id.fill(0);
            cdr.device_id[0] = static_cast<uint8_t>(i);
            cdr.signing_public_key = admin_keys.signingPublicKey();
            devs65.push_back(cdr);
        }
        CHECK_FALSE(store.setContactDevices(cfp, devs65).ok());
        devs65.pop_back();
        CHECK(store.setContactDevices(cfp, devs65).ok());
    }
}
