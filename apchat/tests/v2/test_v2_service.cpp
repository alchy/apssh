// @component apchat-tests
// @purpose   Unit testy Single-Actor ChatServiceV2: sendText, importAndSendAttachment s EXIF stripem + readBlobAt, onBackground/onForeground, wake callback mimo zamky, Sleep pritomnost, per-contact viditelnost, scratchpad revize, skupina do 32 clenu, QoS P0..P4, deterministicky fallback Invite a wipeDevice.
// @depends   core, crypto, ap_secure, apchat_protocol_v2, apchat_service_v2
// @thread    test
#include <apchat/v2/media_guard.h>
#include <apchat/v2/service.h>

#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

using namespace apchat::v2;
namespace fs = std::filesystem;

namespace {

std::atomic<uint64_t> g_svc_tmp_seq{1};

struct TempDir {
    fs::path path;
    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_svc_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_v2_svc_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

ithaca::crypto::SecretBytes makeMasterKey(uint8_t seed = 0x33) {
    std::array<uint8_t, 32> raw{};
    for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(seed + i * 7);
    return ithaca::crypto::SecretBytes(raw);
}

// Sestavi minimalni platny JPEG s EXIF/GPS segmentem APP1 pro overeni strippovani.
std::vector<uint8_t> makeJpegWithExif() {
    std::vector<uint8_t> jpg;
    // SOI
    jpg.push_back(0xFF); jpg.push_back(0xD8);
    // APP1 (EXIF s GPS retezcem)
    const std::string exif = std::string("Exif\0\0GPS_SECRET_50.0755N_14.4378E", 34);
    const uint16_t app1_len = static_cast<uint16_t>(2 + exif.size());
    jpg.push_back(0xFF); jpg.push_back(0xE1);
    jpg.push_back(static_cast<uint8_t>(app1_len >> 8));
    jpg.push_back(static_cast<uint8_t>(app1_len & 0xFF));
    jpg.insert(jpg.end(), exif.begin(), exif.end());
    // APP0 (JFIF - zachova se)
    jpg.insert(jpg.end(), {0xFF, 0xE0, 0x00, 0x07, 'J', 'F', 'I', 'F', 0x00});
    // SOS + obrazova data + EOI
    jpg.insert(jpg.end(), {0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44, 0xFF, 0xD9});
    return jpg;
}

bool containsAscii(std::span<const uint8_t> buf, std::string_view needle) {
    if (needle.empty() || buf.size() < needle.size()) return false;
    return std::search(buf.begin(), buf.end(), needle.begin(), needle.end()) != buf.end();
}

}  // namespace

TEST_CASE("v2_service: sendText, podpis obalky, wake callback mimo zamky a onBackground/onForeground") {
    TempDir tmp;
    auto keys = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys.ok());
    const auto pub_key = keys.value()->signingPublicKey();

    ChatServiceV2Config cfg;
    cfg.store_dir   = tmp.path.string();
    cfg.master_key  = makeMasterKey();
    cfg.device_keys = keys.take();

    auto svc_res = ChatServiceV2::open(std::move(cfg));
    REQUIRE(svc_res.ok());
    auto svc = svc_res.take();
    REQUIRE(svc->start().ok());

    // Wake callback musi byt volan MIMO interni zamky - primy drainEvents() uvnitr nesmi deadlockovat.
    std::atomic<int> wake_calls{0};
    std::atomic<size_t> drained_in_cb{0};
    svc->setWakeCallback([&]() {
        wake_calls.fetch_add(1, std::memory_order_relaxed);
        auto evs = svc->drainEvents();
        drained_in_cb.fetch_add(evs.size(), std::memory_order_relaxed);
    });

    auto conv_id = selfConversationIdV2(svc->selfUserFp());
    REQUIRE(conv_id.ok());

    auto sent = svc->sendText(conv_id.value(), "Ahoj ze Single-Actor jadra v2!");
    REQUIRE(sent.ok());
    CHECK(sent.value().frame.seq == 1);
    CHECK(sent.value().frame.kind == "text.1");
    CHECK(verifyEnvelopeSignature(sent.value().frame, pub_key).ok());
    CHECK(wake_calls.load() >= 1);
    CHECK(drained_in_cb.load() >= 1);

    // Historie a konverzace.
    auto page = svc->historyPage(conv_id.value(), 10);
    REQUIRE(page.ok());
    REQUIRE(page.value().messages.size() == 1);
    CHECK(page.value().messages[0].frame.seq == 1);

    auto convs = svc->conversations();
    REQUIRE(convs.ok());
    REQUIRE(convs.value().size() == 1);
    CHECK(svc->markRead(conv_id.value()).ok());

    // Mobilni zivotni cyklus (prevence iOS 0xdead10cc).
    REQUIRE(svc->onBackground().ok());
    CHECK_FALSE(svc->isStoreOpen());
    auto blocked = svc->sendText(conv_id.value(), "Nelze v pozadi");
    CHECK_FALSE(blocked.ok());
    CHECK(blocked.error().code == ErrorCode::Busy);

    REQUIRE(svc->onForeground().ok());
    CHECK(svc->isStoreOpen());
    REQUIRE(svc->onNetworkChanged().ok());
    REQUIRE(svc->onPushWake(15000).ok());

    auto sent2 = svc->sendText(conv_id.value(), "Po navratu do popredi");
    REQUIRE(sent2.ok());
    CHECK(sent2.value().frame.seq == 2);

    REQUIRE(svc->close().ok());
}

TEST_CASE("v2_service: importAndSendAttachment s EXIF stripem, readBlobAt a zero-plaintext") {
    TempDir tmp;
    auto keys = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys.ok());

    ChatServiceV2Config cfg;
    cfg.store_dir   = tmp.path.string();
    cfg.master_key  = makeMasterKey(0x77);
    cfg.device_keys = keys.take();

    auto svc = ChatServiceV2::open(std::move(cfg)).take();
    auto conv_id = selfConversationIdV2(svc->selfUserFp()).take();

    const auto raw_jpeg = makeJpegWithExif();
    REQUIRE(containsAscii(raw_jpeg, "GPS_SECRET"));

    auto att = svc->importAndSendAttachment(conv_id, raw_jpeg, "image/jpeg", "../../tajna/foto.jpg", "Moje foto");
    REQUIRE(att.ok());
    CHECK(att.value().blob.media_kind == "jpeg");
    CHECK(att.value().blob.mime == "image/jpeg");
    CHECK(att.value().blob.mode == "direct");
    CHECK(att.value().blob.filename == "foto.jpg");
    CHECK(att.value().blob.size_bytes < raw_jpeg.size());

    // Random-access desifrovani bez plaintextu na disku.
    std::vector<uint8_t> decrypted(att.value().blob.size_bytes);
    auto nread = svc->readBlobAt(att.value().blob.blob_id, 0, decrypted);
    REQUIRE(nread.ok());
    CHECK(nread.value() == decrypted.size());
    CHECK_FALSE(containsAscii(decrypted, "GPS_SECRET"));
    CHECK(decrypted[0] == 0xFF);
    CHECK(decrypted[1] == 0xD8);

    // Cteni od nenuloveho offsetu.
    std::array<uint8_t, 4> slice{};
    auto nslice = svc->readBlobAt(att.value().blob.blob_id, 2, slice);
    REQUIRE(nslice.ok());
    CHECK(nslice.value() == 4);
    CHECK(std::equal(slice.begin(), slice.end(), decrypted.begin() + 2));
}

TEST_CASE("v2_service: Sleep pritomnost, per-contact viditelnost, vlastni atributy, scratchpad revize a skupina do 32") {
    TempDir tmp;
    auto keys = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys.ok());

    ChatServiceV2Config cfg;
    cfg.store_dir   = tmp.path.string();
    cfg.master_key  = makeMasterKey(0x99);
    cfg.device_keys = keys.take();

    auto svc = ChatServiceV2::open(std::move(cfg)).take();
    auto conv_id = selfConversationIdV2(svc->selfUserFp()).take();

    // Sleep pritomnost.
    REQUIRE(svc->setMyPresence(PresenceStateV2::Sleep, "Spim do 7:00").ok());
    const auto pres = svc->myPresence();
    CHECK(pres.state == PresenceStateV2::Sleep);
    CHECK(pres.note == "Spim do 7:00");

    // Kontakty + per-contact viditelnost + vlastni atributy.
    UserFp alice_fp{};
    alice_fp.fill(0x42);
    ContactRecord alice;
    alice.user_fp      = alice_fp;
    alice.display_name = "Alice";
    alice.visibility   = ContactVisibility::Visible;
    REQUIRE(svc->upsertContact(alice).ok());
    REQUIRE(svc->setContactVisibility(alice_fp, false).ok());

    ContactAttrDef def{"phone", "Telefon", "tel", 1};
    REQUIRE(svc->defineCustomAttr(def).ok());
    REQUIRE(svc->setContactCustomAttr(alice_fp, "phone", "+420123456789").ok());

    auto contacts = svc->listContacts();
    REQUIRE(contacts.ok());
    REQUIRE(contacts.value().size() == 1);
    CHECK(contacts.value()[0].visibility == ContactVisibility::Invisible);

    auto attrs = svc->getContactCustomAttrs(alice_fp);
    REQUIRE(attrs.ok());
    REQUIRE(attrs.value().size() == 1);
    CHECK(attrs.value()[0].attr_key == "phone");
    CHECK(attrs.value()[0].value == "+420123456789");

    // Scratchpad revize.
    PadId pad_id{};
    pad_id.fill(0x11);
    auto p1 = svc->commitScratchpadWord(conv_id, pad_id, "Nakup", "Mleko ");
    REQUIRE(p1.ok());
    auto p2 = svc->commitScratchpadWord(conv_id, pad_id, "Nakup", "Mleko chleb ");
    REQUIRE(p2.ok());
    CHECK(p2.value().text == "Mleko chleb ");

    auto revs = svc->listScratchpadRevisions(conv_id, pad_id);
    REQUIRE(revs.ok());
    CHECK(revs.value().size() == 2);

    // Skupina: 32 clenu OK (1 tvurce + 31 dalsich), 33 clenu odmitnuto.
    std::vector<GroupMember> members31;
    for (size_t i = 0; i < 31; ++i) {
        auto mk = ithaca::crypto::SoftwareDeviceKeys::generate().take();
        GroupMember gm;
        gm.signing_public_key = mk->signingPublicKey();
        gm.user_fp            = ithaca::ap::secure::userKeyFingerprint(gm.signing_public_key).take();
        gm.role               = GroupRole::Member;
        members31.push_back(gm);
    }
    auto grp32 = svc->createGroup("Tym 32", members31);
    REQUIRE(grp32.ok());
    CHECK(grp32.value().members.size() == 32);

    auto extra = ithaca::crypto::SoftwareDeviceKeys::generate().take();
    GroupMember gm33;
    gm33.signing_public_key = extra->signingPublicKey();
    gm33.user_fp            = ithaca::ap::secure::userKeyFingerprint(gm33.signing_public_key).take();
    gm33.role               = GroupRole::Member;
    members31.push_back(gm33);
    auto grp33 = svc->createGroup("Moc velka", members31);
    CHECK_FALSE(grp33.ok());
    CHECK(grp33.error().code == ErrorCode::InvalidArgument);
}

TEST_CASE("v2_service: 5stupnova QoS fronta P0..P4 a token-bucket skrceni pro big prilohy") {
    TempDir tmp;
    auto keys = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys.ok());

    ChatServiceV2Config cfg;
    cfg.store_dir                   = tmp.path.string();
    cfg.master_key                  = makeMasterKey(0xAA);
    cfg.device_keys                 = keys.take();
    cfg.big_blob_rate_bytes_per_sec = 100;                  // velmi nizky limit pro test skrceni
    cfg.big_blob_burst_bytes        = kMaxFrameBytesV2 + 2; // minimalni povoleny burst (65521 B)

    auto svc = ChatServiceV2::open(std::move(cfg)).take();

    BlobChunkFrameV2 big_chunk;
    big_chunk.blob_id.fill(0xBB);
    big_chunk.offset = 0;
    big_chunk.data.assign(kMaxBlobChunkBytes, 0x55);  // 48 KiB
    big_chunk.eof = false;

    BlobChunkFrameV2 big_chunk2 = big_chunk;
    big_chunk2.offset = kMaxBlobChunkBytes;
    big_chunk2.eof = true;

    BlobChunkFrameV2 direct_chunk;
    direct_chunk.blob_id.fill(0xCC);
    direct_chunk.offset = 0;
    direct_chunk.data.assign(64, 0x33);
    direct_chunk.eof = true;

    PresenceFrameV2 pres{PresenceStateV2::Sleep, "zzz", 1000};
    ByeFrameV2      bye{ByeReasonV2::Shutdown};

    REQUIRE(svc->enqueueOutboundFrame(big_chunk, true).ok());      // P4 #1
    REQUIRE(svc->enqueueOutboundFrame(big_chunk2, true).ok());     // P4 #2
    REQUIRE(svc->enqueueOutboundFrame(direct_chunk, false).ok());  // P3
    REQUIRE(svc->enqueueOutboundFrame(pres, false).ok());          // P2
    REQUIRE(svc->enqueueOutboundFrame(bye, false).ok());           // P0

    auto f0 = svc->takeNextOutboundFrame(1000);
    REQUIRE(f0.has_value());
    CHECK(f0->priority == QosPriority::P0);

    auto f1 = svc->takeNextOutboundFrame(1000);
    REQUIRE(f1.has_value());
    CHECK(f1->priority == QosPriority::P2);

    auto f2 = svc->takeNextOutboundFrame(1000);
    REQUIRE(f2.has_value());
    CHECK(f2->priority == QosPriority::P3);

    // Prvni 48 KiB big chunk projde (burst 65521 B >= ~49 KiB).
    auto f3 = svc->takeNextOutboundFrame(1000);
    REQUIRE(f3.has_value());
    CHECK(f3->priority == QosPriority::P4);

    // Druhy 48 KiB big chunk je priskrcen token-bucketem (zbyva ~16 KiB tokenu < ~49 KiB).
    auto f4_throttled = svc->takeNextOutboundFrame(1000);
    CHECK_FALSE(f4_throttled.has_value());
    CHECK(svc->outboundQueueSize() == 1);
}

TEST_CASE("v2_service: importAndSendAttachmentFd (streamovany binarni soubor + JPEG s EXIF) a re-entrant wake / soubezne close") {
    TempDir tmp;
    auto keys = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys.ok());

    ChatServiceV2Config cfg;
    cfg.store_dir   = tmp.path.string();
    cfg.master_key  = makeMasterKey(0xCC);
    cfg.device_keys = keys.take();

    auto svc = ChatServiceV2::open(std::move(cfg)).take();
    auto conv_id = selfConversationIdV2(svc->selfUserFp()).take();

    // 1. Streamovany binarni soubor > 48 KiB pres FD.
    const fs::path bin_path = tmp.path / "fd_stream.bin";
    std::vector<uint8_t> bin_data(64000);
    for (size_t i = 0; i < bin_data.size(); ++i) bin_data[i] = static_cast<uint8_t>((i * 13 + 5) & 0xFFu);
    {
        FILE* f = std::fopen(bin_path.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite(bin_data.data(), 1, bin_data.size(), f) == bin_data.size());
        std::fclose(f);
    }
#if defined(_WIN32)
    int fd1 = ::_open(bin_path.string().c_str(), _O_RDONLY | _O_BINARY);
#else
    int fd1 = ::open(bin_path.string().c_str(), O_RDONLY);
#endif
    REQUIRE(fd1 >= 0);
    auto r1 = svc->importAndSendAttachmentFd(conv_id, fd1, "application/octet-stream", "stream.bin", "FD bin");
#if defined(_WIN32)
    ::_close(fd1);
#else
    ::close(fd1);
#endif
    REQUIRE(r1.ok());
    CHECK(r1.value().blob.size_bytes == bin_data.size());
    std::vector<uint8_t> out_bin(bin_data.size());
    auto n1 = svc->readBlobAt(r1.value().blob.blob_id, 0, out_bin);
    REQUIRE(n1.ok());
    CHECK(n1.value() == bin_data.size());
    CHECK(out_bin == bin_data);

    // 2. JPEG s EXIF pres FD -> EXIF strip.
    const fs::path jpg_path = tmp.path / "fd_exif.jpg";
    const auto raw_jpeg = makeJpegWithExif();
    {
        FILE* f = std::fopen(jpg_path.string().c_str(), "wb");
        REQUIRE(f != nullptr);
        REQUIRE(std::fwrite(raw_jpeg.data(), 1, raw_jpeg.size(), f) == raw_jpeg.size());
        std::fclose(f);
    }
#if defined(_WIN32)
    int fd2 = ::_open(jpg_path.string().c_str(), _O_RDONLY | _O_BINARY);
#else
    int fd2 = ::open(jpg_path.string().c_str(), O_RDONLY);
#endif
    REQUIRE(fd2 >= 0);
    auto r2 = svc->importAndSendAttachmentFd(conv_id, fd2, "image/jpeg", "foto.jpg", "FD jpg");
#if defined(_WIN32)
    ::_close(fd2);
#else
    ::close(fd2);
#endif
    REQUIRE(r2.ok());
    std::vector<uint8_t> out_jpg(r2.value().blob.size_bytes);
    auto n2 = svc->readBlobAt(r2.value().blob.blob_id, 0, out_jpg);
    REQUIRE(n2.ok());
    CHECK_FALSE(containsAscii(out_jpg, "GPS_SECRET"));

    // 3. Re-entrant volani z WakeCallback nesmi zpusobit self-deadlock (vraci InvalidArgument).
    std::atomic<bool> reentrant_rejected{false};
    svc->setWakeCallback([&]() {
        auto res = svc->markRead(conv_id);
        if (!res.ok() && res.code == ErrorCode::InvalidArgument) {
            reentrant_rejected.store(true, std::memory_order_release);
        }
    });
    REQUIRE(svc->sendText(conv_id, "Test re-entrancy").ok());
    CHECK(reentrant_rejected.load(std::memory_order_acquire));

    // 4. Soubezne close() ze dvou vlaken je 100 % bezpecne.
    std::thread t1([&]() { (void)svc->close(); });
    std::thread t2([&]() { (void)svc->close(); });
    t1.join();
    t2.join();
    CHECK(svc->isClosed());
}

TEST_CASE("v2_service: REV-CRIT-05/REV-HIGH-07/REV-HIGH-08 deterministicka fallback Invite identita (shodny safetyCode), acceptInvite ulozi kontakt, zakaz SVG MIME a wipeDevice vymaze qos_queues") {
    TempDir tmp_a;
    TempDir tmp_b;
    auto dk_a = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    auto dk_b = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());

    ChatServiceV2Config cfg_a;
    cfg_a.store_dir          = tmp_a.path.string();
    cfg_a.master_key         = makeMasterKey(0x12);
    cfg_a.shared_device_keys = dk_a;
    auto svc_a = ChatServiceV2::open(std::move(cfg_a)).take();

    ChatServiceV2Config cfg_b;
    cfg_b.store_dir          = tmp_b.path.string();
    cfg_b.master_key         = makeMasterKey(0x34);
    cfg_b.shared_device_keys = dk_b;
    auto svc_b = ChatServiceV2::open(std::move(cfg_b)).take();

    // REV-CRIT-05: deviceIdOf != surove sha256(pub) a selfUserFp == userKeyFingerprint(pub).
    CHECK(svc_a->deviceId() == ithaca::ap::secure::deviceIdOf(dk_a->signingPublicKey()).take());
    CHECK(svc_a->deviceId() != ithaca::crypto::sha256(dk_a->signingPublicKey()).take());
    CHECK(svc_a->selfUserFp() == ithaca::ap::secure::userKeyFingerprint(dk_a->signingPublicKey()).take());

    // REV-HIGH-07: fallback SignedDeviceList v createInvite/acceptInvite je deterministicky -> safetyCode MUSI souhlasit na obou stranach!
    auto inv1 = svc_a->createInvite("Alice");
    REQUIRE(inv1.ok());
    auto acc_b = svc_b->acceptInvite(inv1.value().code, inv1.value().box_a, "Bob");
    REQUIRE(acc_b.ok());

    // Hned po acceptInvite musi mit Bob ulozeny kontakt Alice i jeji zarizeni v ChatStoreV2!
    auto bob_contacts = svc_b->listContacts();
    REQUIRE(bob_contacts.ok());
    REQUIRE(bob_contacts.value().size() == 1);
    CHECK(bob_contacts.value()[0].user_fp == svc_a->selfUserFp());
    auto bob_devs = svc_b->listAllContactDevices();
    REQUIRE(bob_devs.ok());
    REQUIRE(bob_devs.value().size() == 1);
    CHECK(bob_devs.value()[0].device_id == svc_a->deviceId());

    auto comp_a = svc_a->completeInvite(inv1.value().handle, acc_b.value().box_b);
    REQUIRE(comp_a.ok());
    CHECK(comp_a.value().safety_code == acc_b.value().safety_code);
    CHECK(comp_a.value().safety_code_formatted == acc_b.value().safety_code_formatted);

    // REV-HIGH-08: SVG/HTML MIME v importAndSendAttachment musi byt odmitnuty.
    const auto self_conv = selfConversationIdV2(svc_a->selfUserFp()).take();
    const std::vector<uint8_t> dummy_bytes = {'a', 'b', 'c', 'd'};
    CHECK_FALSE(svc_a->importAndSendAttachment(self_conv, dummy_bytes, "IMAGE/SVG+XML", "x.svg", "").ok());
    CHECK_FALSE(svc_a->importAndSendAttachment(self_conv, dummy_bytes, "Text/HTML", "x.html", "").ok());

    // wipeDevice musi vymazat i qos_queues.
    REQUIRE(svc_a->enqueueOutboundFrame(PresenceFrameV2{PresenceStateV2::Available, "hi", 1000}, false).ok());
    CHECK(svc_a->outboundQueueSize() > 0);
    REQUIRE(svc_a->wipeDevice().ok());
    CHECK(svc_a->outboundQueueSize() == 0);
}

namespace {

void writeBe32Buf(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

std::vector<uint8_t> makeSmallBmffBox(const char (&fourcc)[5], std::span<const uint8_t> payload) {
    std::vector<uint8_t> b;
    writeBe32Buf(b, static_cast<uint32_t>(8u + payload.size()));
    b.insert(b.end(), fourcc, fourcc + 4);
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}

void writeLargeMp4ToFile(const fs::path& file_path, bool inject_gps_in_moov, size_t mdat_payload_bytes) {
    const std::vector<uint8_t> ftyp_body = {'i', 's', 'o', 'm', 0, 0, 0, 0, 'i', 's', 'o', 'm', 'm', 'p', '4', '2'};
    const auto ftyp = makeSmallBmffBox("ftyp", ftyp_body);

    const std::vector<uint8_t> mdhd_body(24, 0x00);
    const auto mdhd = makeSmallBmffBox("mdhd", mdhd_body);
    const auto mdia = makeSmallBmffBox("mdia", mdhd);
    const auto trak = makeSmallBmffBox("trak", mdia);

    std::vector<uint8_t> moov_body = trak;
    if (inject_gps_in_moov) {
        const std::string gps = "+50.0755+014.4378/";
        const auto xyz = makeSmallBmffBox("\xA9xyz", std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(gps.data()), gps.size()));
        const auto udta = makeSmallBmffBox("udta", xyz);
        moov_body.insert(moov_body.end(), udta.begin(), udta.end());
    }
    const auto moov = makeSmallBmffBox("moov", moov_body);

    FILE* f = std::fopen(file_path.string().c_str(), "wb");
    REQUIRE(f != nullptr);
    REQUIRE(std::fwrite(ftyp.data(), 1, ftyp.size(), f) == ftyp.size());
    REQUIRE(std::fwrite(moov.data(), 1, moov.size(), f) == moov.size());

    // Hlavicka velkeho mdat boxu.
    std::vector<uint8_t> mdat_hdr;
    writeBe32Buf(mdat_hdr, static_cast<uint32_t>(8u + mdat_payload_bytes));
    mdat_hdr.insert(mdat_hdr.end(), {'m', 'd', 'a', 't'});
    REQUIRE(std::fwrite(mdat_hdr.data(), 1, mdat_hdr.size(), f) == mdat_hdr.size());

    // Zapiseme >8 MiB mediovych dat, vcetne doslovnych sekvenci "©xyz", "GPS ", "Exif\0\0" a "XMP "!
    const std::string mdat_noise = "\xA9xyz+50.0755+014.4378/ GPS gps loci Exif\0\0 XMP ";
    std::vector<uint8_t> block(65536, 0x3C);
    std::memcpy(block.data() + 128, mdat_noise.data(), mdat_noise.size());

    size_t written = 0;
    while (written < mdat_payload_bytes) {
        const size_t n = std::min<size_t>(block.size(), mdat_payload_bytes - written);
        REQUIRE(std::fwrite(block.data(), 1, n, f) == n);
        written += n;
    }
    std::fclose(f);
}

}  // namespace

TEST_CASE("v2_service: M-06 exception bariera na workeru, M-08 >8 MiB streamovany MP4 a L-19 is_invisible ochrana soukromi") {
    TempDir tmp;
    auto dk = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());

    ChatServiceV2Config cfg;
    cfg.store_dir          = tmp.path.string();
    cfg.master_key         = makeMasterKey(0xE1);
    cfg.shared_device_keys = dk;
    auto svc = ChatServiceV2::open(std::move(cfg)).take();
    const auto self_conv = selfConversationIdV2(svc->selfUserFp()).take();

    // 1. M-06: Vyhozeni std::exception i cizi vyjimky uvnitr worker ulohy NESMI shodit ani zaseknout actor vlakno!
    auto ex1 = svc->debugRunTaskForTesting([]() -> Status {
        throw std::runtime_error("simulated worker exception");
    });
    CHECK_FALSE(ex1.ok());
    CHECK(ex1.code == ErrorCode::Internal);

    auto ex2 = svc->debugRunTaskForTesting([]() -> Status {
        throw 12345;
    });
    CHECK_FALSE(ex2.ok());
    CHECK(ex2.code == ErrorCode::Internal);

    // Worker dale normalne zpracovava zpravy.
    REQUIRE(svc->sendText(self_conv, "Worker zije i po vyjimkach!").ok());

    // 2. M-08: >8 MiB MP4 se sekvenci "©xyz" / "GPS " uvnitr mdat MUSI projit, kdezto "©xyz" v moov/udta MUSI byt odmitnut!
    constexpr size_t kBigMdatBytes = 8u * 1024u * 1024u + 512u * 1024u;  // 8.5 MiB > 8 MiB streaming prah
    const fs::path clean_mp4_path = tmp.path / "clean_8m5.mp4";
    writeLargeMp4ToFile(clean_mp4_path, /*inject_gps_in_moov=*/false, kBigMdatBytes);

#if defined(_WIN32)
    int fd_clean = ::_open(clean_mp4_path.string().c_str(), _O_RDONLY | _O_BINARY);
#else
    int fd_clean = ::open(clean_mp4_path.string().c_str(), O_RDONLY);
#endif
    REQUIRE(fd_clean >= 0);
    auto clean_att = svc->importAndSendAttachmentFd(self_conv, fd_clean, "video/mp4", "video_ok.mp4", "Ciste video");
#if defined(_WIN32)
    ::_close(fd_clean);
#else
    ::close(fd_clean);
#endif
    REQUIRE(clean_att.ok());
    CHECK(clean_att.value().blob.media_kind == "mp4");
    CHECK(clean_att.value().blob.mode == "big");

    const fs::path gps_mp4_path = tmp.path / "gps_8m5.mp4";
    writeLargeMp4ToFile(gps_mp4_path, /*inject_gps_in_moov=*/true, kBigMdatBytes);
#if defined(_WIN32)
    int fd_gps = ::_open(gps_mp4_path.string().c_str(), _O_RDONLY | _O_BINARY);
#else
    int fd_gps = ::open(gps_mp4_path.string().c_str(), O_RDONLY);
#endif
    REQUIRE(fd_gps >= 0);
    auto gps_att = svc->importAndSendAttachmentFd(self_conv, fd_gps, "video/mp4", "video_gps.mp4", "Video s GPS");
#if defined(_WIN32)
    ::_close(fd_gps);
#else
    ::close(fd_gps);
#endif
    CHECK_FALSE(gps_att.ok());
    CHECK(gps_att.error().code == ErrorCode::InvalidArgument);

    // 3. L-19: Kdyz je is_invisible == true, sluzba neprozrazuje online pritomnost ani potvrzeni o precteni (ReadFrameV2)!
    auto peer_dk = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    const UserFp peer_fp = ithaca::ap::secure::userKeyFingerprint(peer_dk->signingPublicKey()).take();
    const DeviceId peer_dev = ithaca::ap::secure::deviceIdOf(peer_dk->signingPublicKey()).take();
    ContactRecord peer_contact;
    peer_contact.user_fp      = peer_fp;
    peer_contact.display_name = "Peer";
    peer_contact.key_verified = true;
    REQUIRE(svc->upsertContact(peer_contact).ok());
    REQUIRE(svc->setContactDevices(peer_fp, {ContactDeviceRecord{peer_fp, peer_dev, peer_dk->signingPublicKey()}}).ok());

    AppSettingsRecord priv;
    priv.is_invisible = true;
    REQUIRE(svc->saveAppSettings(priv).ok());
    CHECK(svc->myPresence().state == PresenceStateV2::Unavailable);

    // Vycistime pripadne predchozi ramce pro peera.
    while (svc->takeNextOutboundFrameForPeer(peer_dev).has_value()) {}

    const ConversationId dm_conv = contactConversationIdV2(svc->selfUserFp(), peer_fp).take();
    MessageFrameV2 inbound_msg;
    inbound_msg.conversation_id  = dm_conv;
    inbound_msg.origin_device_id = peer_dev;
    inbound_msg.stream.fill(0x01);
    inbound_msg.seq              = 1;
    inbound_msg.sent_at_ms       = 1750000000000ull;
    inbound_msg.kind             = "text.1";
    ithaca::ap::codec::CborValue payload = ithaca::ap::codec::CborValue::map();
    payload.set("text", ithaca::ap::codec::CborValue::text("Jsi tam?"));
    inbound_msg.payload_cbor     = ithaca::ap::codec::encodeCbor(payload);
    REQUIRE(signEnvelope(inbound_msg, *peer_dk).ok());
    REQUIRE(svc->onPeerFrame(peer_dev, peer_fp, inbound_msg, peer_dk->signingPublicKey()).ok());

    // Oznaceni konverzace za prectenou v rezimu is_invisible NESMI zaradit zadny ReadFrameV2 pro peer_dev!
    while (svc->takeNextOutboundFrameForPeer(peer_dev).has_value()) {}
    REQUIRE(svc->markRead(dm_conv).ok());
    while (auto item = svc->takeNextOutboundFrameForPeer(peer_dev)) {
        CHECK_FALSE(std::holds_alternative<ReadFrameV2>(item->frame));
        if (const auto* pf = std::get_if<PresenceFrameV2>(&item->frame)) {
            CHECK(pf->state == PresenceStateV2::Unavailable);
        }
    }

    REQUIRE(svc->close().ok());
}
