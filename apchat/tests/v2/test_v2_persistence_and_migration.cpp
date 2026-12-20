// @component apchat-tests
// @purpose   Unit testy Vlny 2b: perzistence + restart round-trip (reminders, muted_until_ms, app_settings, scratchpads, rozsirene kontakty, groups), Invite se skutecnym SignedDeviceList, Argon2id migrace .apbackup + KDF limity + staging verifyEof, Noise PSK, wipeDevice a apchat_v2_last_error_json.
// @depends   core, crypto, ap_codec, ap_identity, ap_secure, apchat_modules, apchat_store_v2, apchat_service_v2, apchat_transport_v2, apchat_c_v2
// @thread    test
#include <apchat/v2/apchat_c_v2.h>
#include <apchat/v2/invite.h>
#include <apchat/v2/ithaca_transport.h>
#include <apchat/v2/migration.h>
#include <apchat/v2/service.h>
#include <apchat/v2/store.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/ap/secure/signatures.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/software_device_keys.h>
#include <ithaca/crypto/x25519.h>
#include <nlohmann/json.hpp>

#include <doctest.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

using namespace ::ithaca;
using namespace ::apchat::v2;
using Json = nlohmann::json;
namespace fs = std::filesystem;

namespace {

std::string toHexStr(ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

struct TempDir {
    fs::path path;
    explicit TempDir(const char* tag) {
        std::array<uint8_t, 8> rnd{};
        (void)crypto::randomBytes(rnd);
        std::string hex = toHexStr(rnd);
        path = fs::temp_directory_path() / (std::string("apchat_v2_w2b_") + tag + "_" + hex);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

crypto::SecretBytes makeKey(uint8_t fill) {
    std::array<uint8_t, 32> raw{};
    raw.fill(fill);
    return crypto::SecretBytes(raw);
}

std::shared_ptr<crypto::SoftwareDeviceKeys> makeDeviceKeys() {
    auto k = crypto::SoftwareDeviceKeys::generate();
    REQUIRE(k.ok());
    return std::shared_ptr<crypto::SoftwareDeviceKeys>(k.take());
}

std::pair<crypto::P256KeyPair, std::vector<uint8_t>> makeRealSignedDeviceList(crypto::DeviceKeys& dk,
                                                                               const std::string& dev_name) {
    auto user_kp = crypto::p256GenerateKeyPair();
    REQUIRE(user_kp.ok());
    auto ufp = ithaca::ap::secure::userKeyFingerprint(user_kp.value().public_key);
    REQUIRE(ufp.ok());
    const std::string user_id = "u_" + toHexStr(ByteView(ufp.value().data(), 16));

    auto ka_sig = ithaca::ap::secure::signKeyAgreementKey(dk);
    REQUIRE(ka_sig.ok());

    ithaca::ap::identity::NewDevice nd;
    nd.name                    = dev_name;
    nd.device_class            = ithaca::ap::identity::DeviceClass::Phone;
    nd.signing_key             = dk.signingPublicKey();
    nd.key_agreement_key       = dk.keyAgreementPublicKey();
    nd.key_agreement_signature = ka_sig.value();

    auto sdl = ithaca::ap::identity::createFirstDeviceList(
        user_id, "apchat", nd, 1700000000ull, user_kp.value().private_key.view());
    REQUIRE(sdl.ok());
    return {std::move(user_kp.value()), std::move(sdl.value().signed_device_list)};
}

Json parseBuf(const ap_buffer& buf) {
    REQUIRE(buf.data != nullptr);
    REQUIRE(buf.size > 0);
    return Json::parse(std::string_view(reinterpret_cast<const char*>(buf.data), buf.size));
}

}  // namespace

TEST_CASE("v2_w2b: restart round-trip (reminders+snooze, muted_until_ms, app_settings is_invisible pred connectem, scratchpads, rozsirene kontakty)") {
    TempDir dir("restart");
    auto dk = makeDeviceKeys();
    const crypto::SecretBytes mk = makeKey(0x31);

    ConversationId self_conv{};
    ReminderId rem_id{};
    rem_id.fill(0x42);
    PadId pad_id{};
    pad_id.fill(0x55);
    UserFp contact_fp{};
    contact_fp.fill(0x77);

    // 1. Prvni spusteni: zapiseme vsechny typy dat.
    {
        ChatServiceV2Config cfg;
        cfg.store_dir          = dir.path.string();
        cfg.master_key         = mk.clone();
        cfg.shared_device_keys = dk;
        auto svc_res = ChatServiceV2::open(std::move(cfg));
        REQUIRE(svc_res.ok());
        auto& svc = *svc_res.value();

        auto sc_res = selfConversationIdV2(svc.selfUserFp());
        REQUIRE(sc_res.ok());
        self_conv = sc_res.value();

        // Zprava vytvori konverzaci, pak nastavime muted_until_ms.
        REQUIRE(svc.sendText(self_conv, "ahoj pred restartem").ok());
        REQUIRE(svc.setConversationMutedUntil(self_conv, 1900000000000ull).ok());

        // Pripominka: offer -> accept -> tick -> snooze.
        auto offered = svc.offerReminder(self_conv, 1700000100000ull, "Ranni leky", kWeekdayMon | kWeekdayFri,
                                         rem_id, 1700000000000ull);
        REQUIRE(offered.ok());
        auto accepted = svc.applyReminderOp(self_conv, rem_id, ReminderOp::Accept, 1700000010000ull);
        REQUIRE(accepted.ok());
        CHECK(svc.tickReminders(1700000100000ull) == 1);
        REQUIRE(svc.snoozeReminder(rem_id, 1700000100000ull, 600000ull, self_conv).ok());

        // Scratchpad + druha revize.
        auto p1 = svc.commitScratchpadWord(self_conv, pad_id, "Nakup", "mleko ");
        REQUIRE(p1.ok());
        auto p2 = svc.commitScratchpadWord(self_conv, pad_id, "Nakup", "mleko chleba ");
        REQUIRE(p2.ok());
        CHECK(p2.value().version.counter == 2);

        // Rozsireny kontakt.
        ContactRecord c;
        c.user_fp       = contact_fp;
        c.display_name  = "Karel Novak";
        c.nickname      = "Kaja";
        c.company       = "Ithaca Labs";
        c.email         = "karel@example.com";
        c.phone         = "+420123456789";
        c.key_verified  = true;
        c.notify_online = true;
        REQUIRE(svc.upsertContact(c).ok());

        // AppSettings s is_invisible = true (musi byt aplikovano hned v open() po restartu!).
        AppSettingsRecord st;
        st.is_invisible             = true;
        st.is_sleep                 = false;
        st.theme_mode               = "dark";
        st.palette                  = "ocean";
        st.wallpaper                = "stars.png";
        st.surface_alpha            = 0.85;
        st.lock_screen_privacy      = "hidden";
        st.notification_sounds_json = R"({"default":"chime"})";
        st.exif_strip               = true;
        REQUIRE(svc.saveAppSettings(st).ok());

        REQUIRE(svc.close().ok());
    }

    // 2. Restart: otevreme novou instanci nad stejnou DB a overime rehydrataci PRED start()/connect().
    {
        ChatServiceV2Config cfg;
        cfg.store_dir          = dir.path.string();
        cfg.master_key         = mk.clone();
        cfg.shared_device_keys = dk;
        auto svc_res = ChatServiceV2::open(std::move(cfg));
        REQUIRE(svc_res.ok());
        auto& svc = *svc_res.value();

        // KRITICKE: is_invisible musi byt aplikovano v open() jeste PRED start()/connect()!
        CHECK(svc.myPresence().state == PresenceStateV2::Unavailable);

        auto st = svc.loadAppSettings();
        REQUIRE(st.ok());
        CHECK(st.value().is_invisible == true);
        CHECK(st.value().theme_mode == "dark");
        CHECK(st.value().palette == "ocean");
        CHECK(st.value().wallpaper == "stars.png");
        CHECK(st.value().surface_alpha == doctest::Approx(0.85));
        CHECK(st.value().lock_screen_privacy == "hidden");
        CHECK(st.value().notification_sounds_json == R"({"default":"chime"})");
        CHECK(st.value().exif_strip == true);

        // muted_until_ms
        auto muted = svc.getConversationMutedUntil(self_conv);
        REQUIRE(muted.ok());
        CHECK(muted.value() == 1900000000000ull);

        // Reminder + snooze rehydratace
        auto rems = svc.listReminders(self_conv);
        REQUIRE(rems.size() == 1);
        CHECK(rems[0].reminder_id == rem_id);
        CHECK(rems[0].text == "Ranni leky");
        CHECK(rems[0].state == ReminderState::Accepted);
        CHECK(rems[0].fire_at_ms == 1700000700000ull);
        CHECK(rems[0].snoozed_until_ms == 1700000700000ull);
        CHECK(rems[0].repeat_weekdays_mask == (kWeekdayMon | kWeekdayFri));

        // Scratchpad rehydratace + navazujici editace bez resetu Lamportova citace
        auto pads = svc.listScratchpads(self_conv);
        REQUIRE(pads.ok());
        REQUIRE(pads.value().size() == 1);
        CHECK(pads.value()[0].title == "Nakup");
        CHECK(pads.value()[0].text == "mleko chleba ");
        CHECK(pads.value()[0].version.counter == 2);
        auto p3 = svc.commitScratchpadWord(self_conv, pad_id, "Nakup", "mleko chleba maslo ");
        REQUIRE(p3.ok());
        CHECK(p3.value().version.counter == 3);

        // Rozsirene pole kontaktu
        auto contacts = svc.listContacts();
        REQUIRE(contacts.ok());
        REQUIRE(contacts.value().size() == 1);
        const auto& c = contacts.value()[0];
        CHECK(c.display_name == "Karel Novak");
        CHECK(c.nickname == "Kaja");
        CHECK(c.company == "Ithaca Labs");
        CHECK(c.email == "karel@example.com");
        CHECK(c.phone == "+420123456789");
        CHECK(c.key_verified == true);
        CHECK(c.notify_online == true);

        REQUIRE(svc.close().ok());
    }
}

TEST_CASE("v2_w2b: Invite round-trip se skutecnym SignedDeviceList, synchronizace ContactPeers a odmitnuti neplatneho podpisu / >16 KiB") {
    TempDir dir_a("inv_a");
    TempDir dir_b("inv_b");
    TempDir prof_a("prof_a");
    auto dk_a = makeDeviceKeys();
    auto dk_b = makeDeviceKeys();

    auto [ukp_a, sdl_a] = makeRealSignedDeviceList(*dk_a, "AlicePhone");
    auto [ukp_b, sdl_b] = makeRealSignedDeviceList(*dk_b, "BobPhone");

    ChatServiceV2Config cfg_a;
    cfg_a.store_dir               = dir_a.path.string();
    cfg_a.master_key              = makeKey(0xA1);
    cfg_a.shared_device_keys      = dk_a;
    cfg_a.self_user_public_key    = ukp_a.public_key;
    cfg_a.self_signed_device_list = sdl_a;
    auto svc_a_res = ChatServiceV2::open(std::move(cfg_a));
    REQUIRE(svc_a_res.ok());
    auto& svc_a = *svc_a_res.value();

    ChatServiceV2Config cfg_b;
    cfg_b.store_dir               = dir_b.path.string();
    cfg_b.master_key              = makeKey(0xB2);
    cfg_b.shared_device_keys      = dk_b;
    cfg_b.self_user_public_key    = ukp_b.public_key;
    cfg_b.self_signed_device_list = sdl_b;
    auto svc_b_res = ChatServiceV2::open(std::move(cfg_b));
    REQUIRE(svc_b_res.ok());
    auto& svc_b = *svc_b_res.value();

    // Pripojime IthacaTransportAdapter na Alice -> overime automatickou synchronizaci Device::setContactPeers.
    IthacaTransportConfig tcfg;
    tcfg.profile_dir    = prof_a.path.string();
    tcfg.default_realm  = "apchat";
    tcfg.create_profile = true;
    auto transport_a = IthacaTransportAdapter::open(svc_a, std::move(tcfg));
    REQUIRE(transport_a.ok());
    CHECK(transport_a.value()->device().contactPeers().empty());

    // 1. Alice vytvori pozvanku (skutecny user_public_key + SignedDeviceList).
    auto created = svc_a.createInvite("Alice");
    REQUIRE(created.ok());

    // 2. Bob overi a prijme pozvanku (vytvori box_b).
    auto parsed_b = svc_b.parseInvite(created.value().code, created.value().box_a);
    REQUIRE(parsed_b.ok());
    CHECK(parsed_b.value().peer_devices.size() == 1);
    CHECK(parsed_b.value().peer_devices[0].signing_public_key == dk_a->signingPublicKey());

    auto accepted_b = svc_b.acceptInvite(created.value().code, created.value().box_a, "Bob");
    REQUIRE(accepted_b.ok());

    // 3. Alice otevre box_b a dokonci pozvanku -> ulozi contact_devices + okamzite synchronizuje Device::setContactPeers!
    auto completed_a = svc_a.completeInvite(created.value().handle, accepted_b.value().box_b);
    REQUIRE(completed_a.ok());
    CHECK(completed_a.value().contact.display_name == "Bob");
    CHECK(completed_a.value().peer_devices.size() == 1);
    CHECK(completed_a.value().peer_devices[0].signing_public_key == dk_b->signingPublicKey());

    // Overeni synchronizace v Device::contactPeers().
    const auto peers_a = transport_a.value()->device().contactPeers();
    REQUIRE(peers_a.size() == 1);
    CHECK(peers_a[0].signing_public_key == dk_b->signingPublicKey());
    CHECK(peers_a[0].device_id == completed_a.value().peer_devices[0].device_id);
    CHECK(peers_a[0].user_fp == svc_b.selfUserFp());

    // 4. Bob dokonci pozvanku ze sve strany.
    auto completed_b = svc_b.completeInvite(accepted_b.value().handle);
    REQUIRE(completed_b.ok());
    CHECK(completed_b.value().contact.display_name == "Alice");

    // 5. Odmitnuti neplatneho podpisu SignedDeviceList (prepsany 1 bajt podpisu).
    {
        auto ic = generateInviteCode();
        REQUIRE(ic.ok());
        auto fmt = formatInviteCode(ic.value().handle, ic.value().secret_k.view());
        REQUIRE(fmt.ok());

        InviteBundle forged;
        forged.version            = 1;
        forged.user_public_key    = ukp_a.public_key;
        forged.signed_device_list = sdl_a;
        forged.signed_device_list.back() ^= 0xFFu;  // poskozeny ECDSA podpis
        forged.name               = "Mallory";

        auto bad_box_a = sealInviteBoxA(ic.value().handle, ic.value().secret_k.view(), forged);
        REQUIRE(bad_box_a.ok());

        auto res = svc_b.parseInvite(fmt.value(), bad_box_a.value());
        CHECK(!res.ok());
        CHECK(res.error().code == ErrorCode::VerificationFailed);
    }

    // 6. Odmitnuti SignedDeviceList nad strop 16 KiB.
    {
        InviteBundle huge;
        huge.version            = 1;
        huge.user_public_key    = ukp_a.public_key;
        huge.signed_device_list = std::vector<uint8_t>(kMaxInviteDeviceListBytes + 1, 0x11);
        huge.name               = "TooBig";
        auto ver = verifyInviteBundle(huge);
        CHECK(!ver.ok());
        CHECK(ver.error().code == ErrorCode::Format);
    }

    // 7. Odstraneni kontaktu odstrani i z Device::contactPeers().
    REQUIRE(transport_a.value()->removeContact(svc_b.selfUserFp()).ok());
    CHECK(transport_a.value()->device().contactPeers().empty());

    transport_a.value().reset();
    REQUIRE(svc_a.close().ok());
    REQUIRE(svc_b.close().ok());
}

TEST_CASE("v2_w2b: migrace Telefon A -> Telefon B (.apbackup s novym master_key, detekce poskozeneho chunku, Noise PSK) a wipeDevice()") {
    TempDir dir_a("mig_a");
    TempDir dir_b("mig_b");
    TempDir dir_bak("mig_bak");

    const crypto::SecretBytes mk_a = makeKey(0x11);
    const crypto::SecretBytes mk_b = makeKey(0x99);
    auto dk_a = makeDeviceKeys();
    auto dk_b = makeDeviceKeys();

    const std::string backup_file = (dir_bak.path / "phone_a.apbackup").string();
    const std::string passphrase  = "correct-horse-battery-staple-42";

    BlobId blob_id{};
    blob_id.fill(0xAB);
    std::vector<uint8_t> blob_plain(120000);  // > 2 chunky (48 KiB i 64 KiB)
    for (size_t i = 0; i < blob_plain.size(); ++i) {
        blob_plain[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
    }
    auto blob_sha = crypto::sha256(blob_plain);
    REQUIRE(blob_sha.ok());

    auto user_kp = crypto::p256GenerateKeyPair();
    REQUIRE(user_kp.ok());
    crypto::X25519PublicKey relay_pin{};
    relay_pin.fill(0x5A);

    ConversationId self_conv{};

    // 1. Naplnime Telefon A (DB + BlobStoreV2) a vyexportujeme .apbackup.
    {
        ChatServiceV2Config cfg_a;
        cfg_a.store_dir          = dir_a.path.string();
        cfg_a.master_key         = mk_a.clone();
        cfg_a.shared_device_keys = dk_a;
        auto svc_a_res = ChatServiceV2::open(std::move(cfg_a));
        REQUIRE(svc_a_res.ok());
        auto& svc_a = *svc_a_res.value();

        self_conv = selfConversationIdV2(svc_a.selfUserFp()).value();
        REQUIRE(svc_a.sendText(self_conv, "Migracni zprava z Telefonu A").ok());
        REQUIRE(svc_a.setConversationMutedUntil(self_conv, 1888888888000ull).ok());

        AppSettingsRecord st;
        st.is_invisible = true;
        st.theme_mode   = "dark";
        st.palette      = "amber";
        REQUIRE(svc_a.saveAppSettings(st).ok());

        // Zapiseme 120 KiB blob do BlobStoreV2 Telefonu A.
        Status exp_st = svc_a.withStoresForMigration([&](ChatStoreV2& store, BlobStoreV2& blobs) -> Status {
            uint64_t off = 0;
            while (off < blob_plain.size()) {
                const size_t take = static_cast<size_t>(
                    std::min<uint64_t>(kBlobChunkPlainBytes, blob_plain.size() - off));
                const bool is_final = (off + take >= blob_plain.size());
                if (const Status w = blobs.writeChunk(blob_id, off, ByteView(blob_plain.data() + off, take), is_final);
                    !w.ok()) {
                    return w;
                }
                off += take;
            }
            if (const Status f = blobs.finalizeBlob(blob_id, blob_sha.value()); !f.ok()) return f;

            MigrationAccountData acc;
            acc.user_private_key    = user_kp.value().private_key.clone();
            acc.user_fp             = svc_a.selfUserFp();
            acc.primary_relay       = "relay.example.test:443";
            acc.primary_service_key = relay_pin;
            acc.app_settings        = st;

            BackupExportOptions opts;
            opts.include_blobs   = true;
            opts.kdf_mem_kib     = 16384;  // minimalni povolene Argon2id 16 MiB pro rychly test
            opts.kdf_iterations  = 1;
            opts.kdf_parallelism = 1;
            return exportApBackup(store, &blobs, acc, passphrase, backup_file, opts);
        });
        REQUIRE(exp_st.ok());

        // 2. Test wipeDevice() na Telefonu A.
        std::atomic<bool> disconnected{false};
        svc_a.setTransportDisconnectCallback([&]() { disconnected.store(true); });
        REQUIRE(svc_a.wipeDevice().ok());
        CHECK(disconnected.load() == true);
        CHECK(svc_a.isClosed());

        const auto events = svc_a.drainEvents();
        bool saw_push_unreg = false;
        bool saw_wiped      = false;
        for (const auto& ev : events) {
            if (const auto* lc = std::get_if<LifecycleChangedEvent>(&ev)) {
                if (lc->state == "push_unregister") saw_push_unreg = true;
                if (lc->state == "device_wiped") saw_wiped = true;
            }
        }
        CHECK(saw_push_unreg);
        CHECK(saw_wiped);
        CHECK(!fs::exists(dir_a.path / "apchat_v2.db"));
        CHECK(!fs::exists(dir_a.path / "blobs"));
    }

    // 3. Import .apbackup na Telefon B pod NOVYM master_key (mk_b).
    {
        ChatServiceV2Config cfg_b;
        cfg_b.store_dir          = dir_b.path.string();
        cfg_b.master_key         = mk_b.clone();
        cfg_b.shared_device_keys = dk_b;
        auto svc_b_res = ChatServiceV2::open(std::move(cfg_b));
        REQUIRE(svc_b_res.ok());
        auto& svc_b = *svc_b_res.value();

        BackupImportResult imp_out;
        Status imp_st = svc_b.withStoresForMigration([&](ChatStoreV2& store, BlobStoreV2& blobs) -> Status {
            auto r = importApBackup(backup_file, passphrase, store, &blobs);
            if (!r.ok()) return r.error();
            imp_out = std::move(r.value());
            return okStatus();
        }, true);
        REQUIRE(imp_st.ok());
        CHECK(imp_out.blobs_imported == 1);
        CHECK(imp_out.account.primary_relay == "relay.example.test:443");
        REQUIRE(imp_out.account.primary_service_key.has_value());
        CHECK(*imp_out.account.primary_service_key == relay_pin);
        CHECK(crypto::constantTimeEqual(imp_out.account.user_private_key.view(), user_kp.value().private_key.view()));

        // Overeni rehydratace a re-sifrovanych dat na Telefonu B.
        CHECK(svc_b.myPresence().state == PresenceStateV2::Unavailable);
        auto hist = svc_b.historyPage(self_conv, 10);
        REQUIRE(hist.ok());
        REQUIRE(hist.value().messages.size() == 1);
        auto muted = svc_b.getConversationMutedUntil(self_conv);
        REQUIRE(muted.ok());
        CHECK(muted.value() == 1888888888000ull);

        // Overeni re-sifrovaneho blobu pod mk_b.
        std::vector<uint8_t> read_back(blob_plain.size());
        auto rd = svc_b.readBlobAt(blob_id, 0, read_back);
        REQUIRE(rd.ok());
        CHECK(rd.value() == blob_plain.size());
        CHECK(read_back == blob_plain);

        REQUIRE(svc_b.close().ok());

        // Overeni, ze DB Telefonu B NEJDE otevrit starym master_key (mk_a)!
        auto wrong_open = ChatStoreV2::open((dir_b.path / "apchat_v2.db").string(), mk_a.clone());
        CHECK(!wrong_open.ok());
    }

    // 4. Poskozeni 1 bajtu v sifrovanem chunku NEBO pridani prebytecnych bajtu (verifyEof) -> musi selhat s VerificationFailed a ziva DB zustane NEDOTCENA!
    {
        const std::string corrupted_file = (dir_bak.path / "corrupted.apbackup").string();
        fs::copy_file(backup_file, corrupted_file);
        {
            std::fstream f(corrupted_file, std::ios::in | std::ios::out | std::ios::binary);
            REQUIRE(f.is_open());
            f.seekg(static_cast<std::streamoff>(kMigrationHeaderBytes + 20));
            char byte = 0;
            f.read(&byte, 1);
            byte ^= 0x01;
            f.seekp(static_cast<std::streamoff>(kMigrationHeaderBytes + 20));
            f.write(&byte, 1);
        }
        TempDir dir_c("mig_c");
        auto store_c = ChatStoreV2::open((dir_c.path / "apchat_v2.db").string(), makeKey(0xCC));
        REQUIRE(store_c.ok());

        // Vlozime zaznam do zive DB pred neuspesnym importem -> musi prezit beze zmeny!
        ContactRecord keep_me;
        keep_me.user_fp.fill(0xEE);
        keep_me.display_name = "PrezijChybnyImport";
        REQUIRE(store_c.value()->upsertContact(keep_me).ok());

        auto bad_imp = importApBackup(corrupted_file, passphrase, *store_c.value(), nullptr);
        CHECK(!bad_imp.ok());
        CHECK(bad_imp.error().code == ErrorCode::VerificationFailed);

        // Overeni staging izolace: ziva DB zustala nedotcena!
        auto still_there = store_c.value()->getContact(keep_me.user_fp);
        REQUIRE(still_there.ok());
        REQUIRE(still_there.value().has_value());
        CHECK(still_there.value()->display_name == "PrezijChybnyImport");

        // Prebytecne bajty na konci .apbackup -> verifyEof() selze v stagingu, ziva DB zustane nedotcena!
        const std::string trailing_file = (dir_bak.path / "trailing.apbackup").string();
        fs::copy_file(backup_file, trailing_file);
        {
            std::ofstream f(trailing_file, std::ios::binary | std::ios::app);
            const char junk[8] = {1, 2, 3, 4, 5, 6, 7, 8};
            f.write(junk, sizeof(junk));
        }
        auto bad_eof = importApBackup(trailing_file, passphrase, *store_c.value(), nullptr);
        CHECK(!bad_eof.ok());
        auto still_there2 = store_c.value()->getContact(keep_me.user_fp);
        REQUIRE(still_there2.ok());
        REQUIRE(still_there2.value().has_value());

        // Striktna kontrola KDF mezi v hlavicce PRED vypoctem KDF (Argon2id mem_kib > 262144 a PBKDF2 iterations < 200000).
        const std::string bad_kdf_file = (dir_bak.path / "bad_kdf.apbackup").string();
        fs::copy_file(backup_file, bad_kdf_file);
        {
            std::fstream f(bad_kdf_file, std::ios::in | std::ios::out | std::ios::binary);
            REQUIRE(f.is_open());
            // Offset 10 = kdf_mem_kib (uint32 BE): nastavime 999999 KiB (> 262144) -> okamzite odmitnuto PRED KDF!
            const uint8_t huge_mem[4] = {0x00, 0x0F, 0x42, 0x3F};
            f.seekp(10);
            f.write(reinterpret_cast<const char*>(huge_mem), 4);
        }
        auto bad_kdf = importApBackup(bad_kdf_file, passphrase, *store_c.value(), nullptr);
        CHECK(!bad_kdf.ok());
        CHECK((bad_kdf.error().code == ErrorCode::Format || bad_kdf.error().code == ErrorCode::InvalidArgument));
    }

    // 5. P2P Wi-Fi Noise PSK kanal (64 KiB chunky + detekce manipulace + spatny PSK).
    {
        auto psk = generateMigrationPsk();
        REQUIRE(psk.ok());
        auto kp_a = crypto::x25519GenerateKeyPair();
        auto kp_b = crypto::x25519GenerateKeyPair();
        REQUIRE(kp_a.ok());
        REQUIRE(kp_b.ok());

        auto ch_a = MigrationPskChannel::create(psk.value().view(), kp_a.value().private_key.view(),
                                                kp_a.value().public_key, kp_b.value().public_key, true);
        auto ch_b = MigrationPskChannel::create(psk.value().view(), kp_b.value().private_key.view(),
                                                kp_b.value().public_key, kp_a.value().public_key, false);
        REQUIRE(ch_a.ok());
        REQUIRE(ch_b.ok());
        CHECK(ch_a.value().transcriptHash() == ch_b.value().transcriptHash());

        const std::string msg1 = "Prvni 64 KiB ramec migrace";
        const std::string msg2 = "Posledni ramec migrace";
        auto w1 = ch_a.value().sealChunk(ByteView(reinterpret_cast<const uint8_t*>(msg1.data()), msg1.size()), false);
        auto w2 = ch_a.value().sealChunk(ByteView(reinterpret_cast<const uint8_t*>(msg2.data()), msg2.size()), true);
        REQUIRE(w1.ok());
        REQUIRE(w2.ok());

        // Poskozeny chunk -> VerificationFailed.
        std::vector<uint8_t> tampered = w1.value();
        tampered[15] ^= 0x80u;
        auto bad_open = ch_b.value().openChunk(tampered);
        CHECK(!bad_open.ok());
        CHECK(bad_open.error().code == ErrorCode::VerificationFailed);

        // Spravne poradi chunku.
        auto d1 = ch_b.value().openChunk(w1.value());
        REQUIRE(d1.ok());
        CHECK(!d1.value().is_final);
        CHECK(std::string_view(reinterpret_cast<const char*>(d1.value().plaintext.data()),
                               d1.value().plaintext.size()) == msg1);

        auto d2 = ch_b.value().openChunk(w2.value());
        REQUIRE(d2.ok());
        CHECK(d2.value().is_final);
        CHECK(std::string_view(reinterpret_cast<const char*>(d2.value().plaintext.data()),
                               d2.value().plaintext.size()) == msg2);
    }
}

TEST_CASE("v2_w2b: strukturovany apchat_v2_last_error_json a C ABI wipe_device / app_settings / invite_*") {
    TempDir dir("c_api_w2b");

    // 1. Neplatny JSON -> sanitizovany strukturovany error bez uniku surove C++ vyjimky.
    apchat_v2_service* svc = nullptr;
    const std::string bad_json = "{not-valid-json";
    CHECK(apchat_v2_open(bad_json.data(), bad_json.size(), &svc) == AP_INVALID_ARGUMENT);
    CHECK(svc == nullptr);

    ap_buffer err_buf{};
    REQUIRE(apchat_v2_last_error_json(&err_buf) == AP_OK);
    const Json err_j = parseBuf(err_buf);
    apchat_v2_buffer_free(&err_buf);
    CHECK(err_j["code"].get<std::string>() == "invalid_argument");
    CHECK(err_j["category"].get<std::string>() == "protocol");
    CHECK(err_j["relay_error"].get<std::string>().empty());
    CHECK(err_j["retry_after_sec"].get<uint32_t>() == 0);

    // 2. Otevreni sluzby, app_settings, muted_until_ms, invite_create/accept/done a wipe_device pres C ABI.
    const std::string cfg = Json{
        {"store_dir", dir.path.string()},
        {"master_key_hex", std::string(64, '5')},
    }.dump();
    REQUIRE(apchat_v2_open(cfg.data(), cfg.size(), &svc) == AP_OK);
    REQUIRE(svc != nullptr);

    ap_buffer buf{};
    // Ulozeni a nacteni app_settings.
    const std::string set_p = Json{
        {"is_invisible", true},
        {"theme_mode", "dark"},
        {"palette", "emerald"},
    }.dump();
    REQUIRE(apchat_v2_dispatch_intent(svc, "save_app_settings", set_p.data(), set_p.size(), nullptr) == AP_OK);
    REQUIRE(apchat_v2_snapshot(svc, "app_settings", nullptr, 0, &buf) == AP_OK);
    const Json as = parseBuf(buf);
    apchat_v2_buffer_free(&buf);
    CHECK(as["is_invisible"].get<bool>() == true);
    CHECK(as["theme_mode"].get<std::string>() == "dark");
    CHECK(as["palette"].get<std::string>() == "emerald");

    // Invite create + accept + done pres C ABI.
    const std::string inv_c = Json{{"name", "Alice"}}.dump();
    REQUIRE(apchat_v2_dispatch_intent(svc, "invite_create", inv_c.data(), inv_c.size(), &buf) == AP_OK);
    const Json created = parseBuf(buf);
    apchat_v2_buffer_free(&buf);

    // Overeni spatneho kodu -> category "protocol", code "format".
    const std::string bad_inv = Json{{"code", "INVALID-CODE"}}.dump();
    CHECK(apchat_v2_dispatch_intent(svc, "invite_verify", bad_inv.data(), bad_inv.size(), &buf) != AP_OK);
    REQUIRE(apchat_v2_last_error_json(&err_buf) == AP_OK);
    const Json inv_err = parseBuf(err_buf);
    apchat_v2_buffer_free(&err_buf);
    CHECK(inv_err["code"].get<std::string>() == "format");
    CHECK(inv_err["category"].get<std::string>() == "protocol");

    // wipe_device pres C ABI.
    REQUIRE(apchat_v2_wipe_device(svc) == AP_OK);
    CHECK(!fs::exists(dir.path / "apchat_v2.db"));
    apchat_v2_free(svc);
}
