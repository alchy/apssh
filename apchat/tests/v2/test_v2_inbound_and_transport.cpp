// @component apchat-tests
// @purpose   Testy Faze B1: InboundDispatcher (Alice <-> Bob podepsane MessageFrameV2 text/reminder.1/call.1/scratchpad.1, Presence, Ack), REV-HIGH-05 autorizace skupin a ochrana proti Conversation Squatting, ContactDirectoryBridge, anti-HoL watermark a CallDatagramLink.
// @depends   core, crypto, ap_codec, ap_connection, apchat_transport_v2
// @thread    test
#include <apchat/v2/ithaca_transport.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/connection/session_connection.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/ap/secure/signatures.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/p256.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

using namespace apchat::v2;
namespace fs = std::filesystem;

namespace {

std::atomic<uint64_t> g_b1_tmp_seq{1};

struct TempDir {
    fs::path path;
    TempDir() {
        const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        const uint64_t id = g_b1_tmp_seq.fetch_add(1, std::memory_order_relaxed);
        path = fs::temp_directory_path() / ("apchat_v2_b1_test_" + std::to_string(now) + "_" + std::to_string(id));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

ithaca::crypto::SecretBytes makeMasterKey(uint8_t seed) {
    std::array<uint8_t, 32> raw{};
    for (size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<uint8_t>(seed + i * 11);
    return ithaca::crypto::SecretBytes(raw);
}

UserFp makeFp(uint8_t seed) {
    UserFp fp{};
    for (size_t i = 0; i < fp.size(); ++i) fp[i] = static_cast<uint8_t>(seed + i);
    return fp;
}

struct PeerNode {
    TempDir                                     dir;
    std::shared_ptr<ithaca::crypto::DeviceKeys> keys;
    ithaca::crypto::P256PublicKey               pub{};
    UserFp                                      user_fp{};
    std::unique_ptr<ChatServiceV2>              svc;

    explicit PeerNode(uint8_t seed) {
        auto k = ithaca::crypto::SoftwareDeviceKeys::generate();
        REQUIRE(k.ok());
        keys = std::shared_ptr<ithaca::crypto::DeviceKeys>(k.take());
        pub  = keys->signingPublicKey();
        user_fp = makeFp(seed);

        ChatServiceV2Config cfg;
        cfg.store_dir          = dir.path.string();
        cfg.master_key         = makeMasterKey(seed);
        cfg.shared_device_keys = keys;
        cfg.self_user_fp       = user_fp;
        cfg.primary_relay      = "relay-primary.example:443";
        RelayEndpointConfig sec;
        sec.host        = "relay-secondary.example:443";
        sec.service_key = ithaca::crypto::X25519PublicKey{};
        sec.service_key->fill(0x5A);
        cfg.secondary_relay = sec;
        cfg.failover_policy = RelayFailoverConfig{2, 120000};

        auto s = ChatServiceV2::open(std::move(cfg));
        REQUIRE(s.ok());
        svc = s.take();
        REQUIRE(svc->start().ok());
    }
};

}  // namespace

TEST_CASE("v2_inbound: Alice <-> Bob vymena podepsanych MessageFrameV2 (text, reminder.1, call.1), Presence a Ack") {
    PeerNode alice(0x11);
    PeerNode bob(0x22);

    auto conv_res = contactConversationIdV2(alice.user_fp, bob.user_fp);
    REQUIRE(conv_res.ok());
    const ConversationId conv_id = conv_res.value();

    REQUIRE(bob.svc->onPeerConnected(alice.svc->deviceId(), alice.user_fp).ok());
    REQUIRE(alice.svc->onPeerConnected(bob.svc->deviceId(), bob.user_fp).ok());
    (void)bob.svc->drainEvents();
    (void)alice.svc->drainEvents();

    // 1. Textova zprava Alice -> Bob
    auto sent_txt = alice.svc->sendText(conv_id, "Ahoj Bobe z apchat v2!");
    REQUIRE(sent_txt.ok());
    auto out_txt = alice.svc->takeNextOutboundFrame(1000);
    REQUIRE(out_txt.has_value());
    REQUIRE(std::holds_alternative<MessageFrameV2>(out_txt->frame));

    REQUIRE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, out_txt->frame, alice.pub).ok());

    auto bob_hist = bob.svc->historyPage(conv_id, 10);
    REQUIRE(bob_hist.ok());
    REQUIRE(bob_hist.value().messages.size() == 1);
    CHECK(bob_hist.value().messages[0].frame.kind == "text.1");

    auto bob_evs = bob.svc->drainEvents();
    bool got_msg_added = false;
    for (const auto& ev : bob_evs) {
        if (const auto* ma = std::get_if<MessageAddedEvent>(&ev)) {
            got_msg_added = true;
            CHECK_FALSE(ma->own);
        }
    }
    CHECK(got_msg_added);

    // 2. Pripominka (reminder.1) Alice -> Bob
    const uint64_t now_ms  = 1700000000000ull;
    const uint64_t fire_ms = now_ms + 600000ull;
    auto rem_offer = alice.svc->offerReminder(conv_id, fire_ms, "Zavolat mame", 0, std::nullopt, now_ms);
    REQUIRE(rem_offer.ok());
    auto out_rem = alice.svc->takeNextOutboundFrame(1001);
    REQUIRE(out_rem.has_value());

    REQUIRE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, out_rem->frame, alice.pub).ok());
    auto bob_rems = bob.svc->listReminders(conv_id);
    REQUIRE(bob_rems.size() == 1);
    CHECK(bob_rems[0].text == "Zavolat mame");
    CHECK(bob_rems[0].state == ReminderState::Pending);
    CHECK(bob_rems[0].proposer_user_fp == alice.user_fp);

    // 3. Hovor (call.1) Offer Alice -> Bob, Answer Bob -> Alice -> oba maji odvozene media klice
    auto call_offer = alice.svc->startCall(conv_id, AudioProfile::VoiceOpus, false, true);
    REQUIRE(call_offer.ok());
    auto out_offer = alice.svc->takeNextOutboundFrame(1002);
    REQUIRE(out_offer.has_value());

    REQUIRE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, out_offer->frame, alice.pub).ok());
    const auto bob_call_ringing = bob.svc->callState();
    CHECK(bob_call_ringing.state == CallState::IncomingRinging);
    REQUIRE(bob_call_ringing.call_id.has_value());
    CHECK(*bob_call_ringing.call_id == call_offer.value().call_id);

    auto call_ans = bob.svc->acceptCall(call_offer.value().call_id, AudioProfile::VoiceOpus, false);
    REQUIRE(call_ans.ok());
    auto out_ans = bob.svc->takeNextOutboundFrame(1003);
    REQUIRE(out_ans.has_value());

    REQUIRE(alice.svc->onPeerFrame(bob.svc->deviceId(), bob.user_fp, out_ans->frame, bob.pub).ok());
    CHECK(alice.svc->callState().has_media_keys);
    CHECK(bob.svc->callState().has_media_keys);

    // 4. PresenceFrameV2 -> PresenceChangedEvent
    (void)bob.svc->drainEvents();
    PresenceFrameV2 pres;
    pres.state      = PresenceStateV2::Sleep;
    pres.note       = "Dobrou noc";
    pres.changed_at = 1700000100ull;
    REQUIRE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{pres}, alice.pub).ok());
    bool got_pres = false;
    for (const auto& ev : bob.svc->drainEvents()) {
        if (const auto* pe = std::get_if<PresenceChangedEvent>(&ev)) {
            got_pres = true;
            CHECK(pe->state == PresenceStateV2::Sleep);
            CHECK(pe->note == "Dobrou noc");
        }
    }
    CHECK(got_pres);

    // 5. AckFrameV2 -> PeerHaveRecord
    AckFrameV2 ack;
    ack.conversation_id  = conv_id;
    ack.origin_device_id = bob.svc->deviceId();
    ack.stream           = sent_txt.value().frame.stream;
    ack.received         = 5;
    ack.have             = 5;
    REQUIRE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{ack}, alice.pub).ok());
    auto peer_haves = bob.svc->listPeerHave(conv_id);
    REQUIRE(peer_haves.ok());
    REQUIRE(peer_haves.value().size() == 1);
    CHECK(peer_haves.value()[0].peer_device_id == alice.svc->deviceId());
    CHECK(peer_haves.value()[0].have_seq == 5);

    bob.svc->onPeerDisconnected(alice.svc->deviceId());
    alice.svc->onPeerDisconnected(bob.svc->deviceId());
}

TEST_CASE("v2_inbound: zamitnuti podvrzeneho podpisu a ciziho sender_user_fp != peer_account_fp") {
    PeerNode alice(0x31);
    PeerNode bob(0x32);
    PeerNode mallory(0x33);

    auto conv_res = contactConversationIdV2(alice.user_fp, bob.user_fp);
    REQUIRE(conv_res.ok());
    const ConversationId conv_id = conv_res.value();

    // 1. Podvrzeny podpis (bit-flip v podpisu) -> VerificationFailed.
    auto sent = alice.svc->sendText(conv_id, "Original text");
    REQUIRE(sent.ok());
    auto out = alice.svc->takeNextOutboundFrame(2000);
    REQUIRE(out.has_value());

    MessageFrameV2 tampered = std::get<MessageFrameV2>(out->frame);
    tampered.sig[0] ^= 0xFFu;
    const Status bad_sig = bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{tampered}, alice.pub);
    CHECK_FALSE(bad_sig.ok());
    CHECK(bad_sig.code == ErrorCode::VerificationFailed);

    // 2. Podpis spatnym klicem (Mallory podpisuje jako Alice) -> VerificationFailed.
    const Status wrong_key = bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, out->frame, mallory.pub);
    CHECK_FALSE(wrong_key.ok());
    CHECK(wrong_key.code == ErrorCode::VerificationFailed);

    // 3. Cizi kontakt (Mallory) se snazi podvrhnout sender_user_fp = Alice v payloadu -> VerificationFailed.
    ithaca::ap::codec::CborValue spoof_payload = ithaca::ap::codec::CborValue::map();
    spoof_payload.set("sender_user_fp",
                      ithaca::ap::codec::CborValue::bytes(
                          std::vector<uint8_t>(alice.user_fp.begin(), alice.user_fp.end())));
    spoof_payload.set("text", ithaca::ap::codec::CborValue::text("Impersonation attempt"));

    MessageFrameV2 spoof_msg;
    spoof_msg.conversation_id  = conv_id;
    spoof_msg.origin_device_id = mallory.svc->deviceId();
    spoof_msg.stream           = {1, 2, 3, 4, 5, 6, 7, 8};
    spoof_msg.seq              = 1;
    spoof_msg.sent_at_ms       = 1700000001000ull;
    spoof_msg.kind             = "chat";
    spoof_msg.payload_cbor     = ithaca::ap::codec::encodeCbor(spoof_payload);
    REQUIRE(signEnvelope(spoof_msg, *mallory.keys).ok());

    const Status spoof_st = bob.svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                                 FrameV2{spoof_msg}, mallory.pub);
    CHECK_FALSE(spoof_st.ok());
    CHECK(spoof_st.code == ErrorCode::VerificationFailed);

    // 4. Cizi kontakt nesmi vkladat zpravy do vlastni Self konverzace Boba -> VerificationFailed.
    auto bob_self_conv = selfConversationIdV2(bob.user_fp);
    REQUIRE(bob_self_conv.ok());
    ithaca::ap::codec::CborValue self_attack_payload = ithaca::ap::codec::CborValue::map();
    self_attack_payload.set("text", ithaca::ap::codec::CborValue::text("Injected into Notes"));
    MessageFrameV2 self_attack;
    self_attack.conversation_id  = bob_self_conv.value();
    self_attack.origin_device_id = mallory.svc->deviceId();
    self_attack.stream           = {1, 2, 3, 4, 5, 6, 7, 8};
    self_attack.seq              = 2;
    self_attack.sent_at_ms       = 1700000002000ull;
    self_attack.kind             = "text";
    self_attack.payload_cbor     = ithaca::ap::codec::encodeCbor(self_attack_payload);
    REQUIRE(signEnvelope(self_attack, *mallory.keys).ok());

    const Status self_st = bob.svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                                FrameV2{self_attack}, mallory.pub);
    CHECK_FALSE(self_st.ok());
    CHECK(self_st.code == ErrorCode::VerificationFailed);

    // 5. REV-HIGH-05 Conversation Squatting: Mallory nesmi vkladat Message/Ack/Read do 1:1 konverzace Alice<->Bob!
    ithaca::ap::codec::CborValue squat_payload = ithaca::ap::codec::CborValue::map();
    squat_payload.set("text", ithaca::ap::codec::CborValue::text("Squatting into Alice-Bob conv"));
    MessageFrameV2 squat_msg;
    squat_msg.conversation_id  = conv_id;
    squat_msg.origin_device_id = mallory.svc->deviceId();
    squat_msg.stream           = {1, 2, 3, 4, 5, 6, 7, 8};
    squat_msg.seq              = 3;
    squat_msg.sent_at_ms       = 1700000003000ull;
    squat_msg.kind             = "text.1";
    squat_msg.payload_cbor     = ithaca::ap::codec::encodeCbor(squat_payload);
    REQUIRE(signEnvelope(squat_msg, *mallory.keys).ok());
    CHECK_FALSE(bob.svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                     FrameV2{squat_msg}, mallory.pub).ok());

    AckFrameV2 squat_ack;
    squat_ack.conversation_id  = conv_id;
    squat_ack.origin_device_id = bob.svc->deviceId();
    squat_ack.stream           = {1, 2, 3, 4, 5, 6, 7, 8};
    squat_ack.received         = 1;
    squat_ack.have             = 1;
    CHECK_FALSE(bob.svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                     FrameV2{squat_ack}, mallory.pub).ok());

    ReadFrameV2 squat_read;
    squat_read.conversation_id = conv_id;
    squat_read.read_at_ms      = 1700000004000ull;
    CHECK_FALSE(bob.svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                     FrameV2{squat_read}, mallory.pub).ok());

    // 6. REV-HIGH-05 Zablokovany kontakt musi byt odmitnut i na Presence, Ack a Read!
    ContactRecord blocked_alice;
    blocked_alice.user_fp      = alice.user_fp;
    blocked_alice.display_name = "Alice";
    blocked_alice.blocked      = true;
    REQUIRE(bob.svc->upsertContact(blocked_alice).ok());

    PresenceFrameV2 pres{PresenceStateV2::Available, "hi", 1700000005ull};
    CHECK_FALSE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{pres}, alice.pub).ok());
    AckFrameV2 alice_ack = squat_ack;
    CHECK_FALSE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{alice_ack}, alice.pub).ok());
    ReadFrameV2 alice_read = squat_read;
    CHECK_FALSE(bob.svc->onPeerFrame(alice.svc->deviceId(), alice.user_fp, FrameV2{alice_read}, alice.pub).ok());

    // 7. REV-HIGH-05 Autorizace skupin: neclen skupiny (Mallory) nesmi posilat do skupinove konverzace!
    REQUIRE(bob.svc->blockContact(alice.user_fp, false).ok());
    PeerNode grp_admin(0x51);
    PeerNode grp_member(0x52);
    // U skupinovych clenu musi user_fp odpovidat userKeyFingerprint(signing_public_key).
    ChatServiceV2Config g_adm_cfg;
    TempDir g_adm_dir;
    g_adm_cfg.store_dir          = g_adm_dir.path.string();
    g_adm_cfg.master_key         = makeMasterKey(0x61);
    g_adm_cfg.shared_device_keys = grp_admin.keys;
    auto g_adm_svc = ChatServiceV2::open(std::move(g_adm_cfg)).take();

    ChatServiceV2Config g_mem_cfg;
    TempDir g_mem_dir;
    g_mem_cfg.store_dir          = g_mem_dir.path.string();
    g_mem_cfg.master_key         = makeMasterKey(0x62);
    g_mem_cfg.shared_device_keys = grp_member.keys;
    auto g_mem_svc = ChatServiceV2::open(std::move(g_mem_cfg)).take();

    GroupMember gm_mem;
    gm_mem.user_fp             = g_mem_svc->selfUserFp();
    gm_mem.signing_public_key  = grp_member.pub;
    gm_mem.role                = GroupRole::Member;
    auto roster = g_adm_svc->createGroup("Bezpecna skupina", {gm_mem});
    REQUIRE(roster.ok());
    auto out_roster = g_adm_svc->takeNextOutboundFrame(5000);
    REQUIRE(out_roster.has_value());

    // Member prijme group_roster.1 od Admina -> OK.
    REQUIRE(g_mem_svc->onPeerFrame(g_adm_svc->deviceId(), g_adm_svc->selfUserFp(),
                                   out_roster->frame, grp_admin.pub).ok());

    // Mallory (neni clenem skupiny) zkusi poslat zpravu do roster->group_id -> VerificationFailed!
    MessageFrameV2 mallory_grp_msg;
    mallory_grp_msg.conversation_id  = roster.value().group_id;
    mallory_grp_msg.origin_device_id = mallory.svc->deviceId();
    mallory_grp_msg.stream           = {9, 9, 9, 9, 9, 9, 9, 9};
    mallory_grp_msg.seq              = 1;
    mallory_grp_msg.sent_at_ms       = 1700000006000ull;
    mallory_grp_msg.kind             = "text.1";
    mallory_grp_msg.roster_ver       = 1;
    mallory_grp_msg.payload_cbor     = ithaca::ap::codec::encodeCbor(squat_payload);
    REQUIRE(signEnvelope(mallory_grp_msg, *mallory.keys).ok());
    CHECK_FALSE(g_mem_svc->onPeerFrame(mallory.svc->deviceId(), mallory.user_fp,
                                       FrameV2{mallory_grp_msg}, mallory.pub).ok());
}

TEST_CASE("v2_transport: contact_devices + ContactDirectoryBridge -> Device::setContactPeers + anti-HoL + Session::sendBacklogBytes + CallDatagramLink") {
    PeerNode alice(0x41);
    PeerNode bob(0x42);

    // 1. Ulozeni ContactRecord s krypto poli + contact_devices.
    ContactRecord bob_contact;
    bob_contact.user_fp            = bob.user_fp;
    bob_contact.display_name       = "Bob";
    bob_contact.user_public_key.assign(bob.pub.begin(), bob.pub.end());
    bob_contact.signed_device_list = {0xA1, 0x61, 'v', 0x01};
    REQUIRE(alice.svc->upsertContact(bob_contact).ok());

    auto contacts = alice.svc->listContacts();
    REQUIRE(contacts.ok());
    REQUIRE(contacts.value().size() == 1);
    CHECK(contacts.value()[0].user_public_key.size() == 65);
    CHECK(contacts.value()[0].signed_device_list == bob_contact.signed_device_list);

    ContactDeviceRecord bob_dev;
    bob_dev.user_fp            = bob.user_fp;
    bob_dev.device_id          = bob.svc->deviceId();
    bob_dev.signing_public_key = bob.pub;
    REQUIRE(alice.svc->setContactDevices(bob.user_fp, {bob_dev}).ok());

    auto all_devs = alice.svc->listAllContactDevices();
    REQUIRE(all_devs.ok());
    REQUIRE(all_devs.value().size() == 1);
    CHECK(all_devs.value()[0] == bob_dev);

    // 2. IthacaTransportAdapter: Device::Options + ContactDirectoryBridge -> Device::setContactPeers().
    TempDir profile_dir;
    IthacaTransportConfig tcfg;
    tcfg.profile_dir = profile_dir.path.string();
    const auto opts = IthacaTransportAdapter::buildDeviceOptions(*alice.svc, tcfg);
    REQUIRE(opts.contact_applications.size() == 1);
    CHECK(opts.contact_applications[0] == "chat");
    CHECK(opts.default_realm == "apchat");
    CHECK(opts.secondary_relay.has_value());
    CHECK(opts.secondary_relay->host == "relay-secondary.example:443");
    CHECK(opts.failover.failover_after_failures == 2);
    CHECK(opts.device_keys == alice.keys);

    auto adapter_res = IthacaTransportAdapter::open(*alice.svc, std::move(tcfg));
    REQUIRE(adapter_res.ok());
    auto adapter = adapter_res.take();

    const auto peers = adapter->device().contactPeers();
    REQUIRE(peers.size() == 1);
    CHECK(peers[0].device_id == bob.svc->deviceId());
    CHECK(peers[0].signing_public_key == bob.pub);
    CHECK(peers[0].user_fp == bob.user_fp);

    // Zablokovany kontakt se po syncContactPeers() odebere z Device::contactPeers().
    REQUIRE(alice.svc->blockContact(bob.user_fp, true).ok());
    REQUIRE(adapter->syncContactPeers().ok());
    CHECK(adapter->device().contactPeers().empty());

    // onNetworkChanged() propaguje do ChatServiceV2 i Device::reconnectNow().
    REQUIRE(adapter->onNetworkChanged().ok());

    // 3. Anti-HoL watermark: kdyz allow_bulk == false, P3/P4 zustavaji ve fronte, ale P0..P2 projdou.
    BlobChunkFrameV2 chunk;
    chunk.blob_id = makeFp(0x77);
    chunk.offset  = 0;
    chunk.data    = {1, 2, 3, 4};
    chunk.eof     = true;
    REQUIRE(alice.svc->enqueueOutboundFrame(FrameV2{chunk}, false).ok());  // P3
    REQUIRE(alice.svc->enqueueOutboundFrame(FrameV2{chunk}, true).ok());   // P4

    CHECK_FALSE(alice.svc->takeNextOutboundFrame(3000, /*allow_bulk=*/false).has_value());

    PresenceFrameV2 p2;
    p2.state      = PresenceStateV2::Available;
    p2.changed_at = 1700000200ull;
    REQUIRE(alice.svc->enqueueOutboundFrame(FrameV2{p2}, false).ok());  // P2

    auto took_p2 = alice.svc->takeNextOutboundFrame(3000, /*allow_bulk=*/false);
    REQUIRE(took_p2.has_value());
    CHECK(took_p2->priority == QosPriority::P2);
    CHECK_FALSE(alice.svc->takeNextOutboundFrame(3000, /*allow_bulk=*/false).has_value());

    auto took_p3 = alice.svc->takeNextOutboundFrame(3000, /*allow_bulk=*/true);
    REQUIRE(took_p3.has_value());
    CHECK(took_p3->priority == QosPriority::P3);

    // 4. Staticke overeni signatury Session::sendBacklogBytes() a SessionConnection::sendBacklogBytes() v ithaca-lib.
    static_assert(std::is_same_v<decltype(&ithaca::ap::device::Session::sendBacklogBytes),
                                 size_t (ithaca::ap::device::Session::*)() const noexcept>);
    static_assert(std::is_same_v<decltype(&ithaca::ap::connection::SessionConnection::sendBacklogBytes),
                                 size_t (ithaca::ap::connection::SessionConnection::*)() const noexcept>);

    // 5. createCallDatagramLink(): predani mediaKeyTx/mediaKeyRx z CallEngine do NoiseDatagramLink nad loopback UDP.
    CallEngine caller_eng;
    CallEngine callee_eng;
    CallId cid{};
    cid.fill(0x55);
    MediaSalt salt_a{};
    salt_a.fill(0xA1);
    MediaSalt salt_b{};
    salt_b.fill(0xB2);

    auto conv_id = contactConversationIdV2(alice.user_fp, bob.user_fp).value();
    auto off = caller_eng.startOutgoingCall(conv_id, cid, AudioProfile::VoiceOpus, false, true, salt_a, 1000);
    REQUIRE(off.ok());
    REQUIRE(callee_eng.onRemoteSignal(conv_id, alice.user_fp, off.value(), 1001).ok());
    auto ans = callee_eng.acceptIncomingCall(cid, AudioProfile::VoiceOpus, false, salt_b, 1002);
    REQUIRE(ans.ok());
    REQUIRE(caller_eng.onRemoteSignal(conv_id, bob.user_fp, ans.value(), 1003).ok());
    REQUIRE(caller_eng.hasMediaKeys());
    REQUIRE(callee_eng.hasMediaKeys());

    auto sock_a = std::make_shared<ithaca::net::UdpProbe>();
    auto sock_b = std::make_shared<ithaca::net::UdpProbe>();
    REQUIRE(sock_a->open().ok());
    REQUIRE(sock_b->open().ok());

    ithaca::net::Endpoint ep_a{{127, 0, 0, 1}, sock_a->localPort()};
    ithaca::net::Endpoint ep_b{{127, 0, 0, 1}, sock_b->localPort()};

    auto link_a = createCallDatagramLink(caller_eng, sock_a, ep_b, /*allow_loopback=*/true);
    auto link_b = createCallDatagramLink(callee_eng, sock_b, ep_a, /*allow_loopback=*/true);
    REQUIRE(link_a.ok());
    REQUIRE(link_b.ok());

    const std::vector<uint8_t> audio_frame = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02};
    REQUIRE(link_a.value()->send(audio_frame, /*stream_tag=*/1).ok());
    auto rx = link_b.value()->receive(1000);
    REQUIRE(rx.ok());
    CHECK(rx.value().stream_tag == 1);
    CHECK(rx.value().payload == audio_frame);

    link_a.value()->close();
    link_b.value()->close();
}

namespace {

std::string hexBytes(ByteView b) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (uint8_t v : b) {
        out.push_back(kHex[(v >> 4) & 0x0Fu]);
        out.push_back(kHex[v & 0x0Fu]);
    }
    return out;
}

class LoopbackRelayHub {
public:
    struct SharedSessionPipe {
        ithaca::ap::control::Id16 session_id{};
        DeviceId                  caller_dev{};
        std::optional<UserFp>     caller_fp;
        DeviceId                  callee_dev{};
        std::optional<UserFp>     callee_fp;

        std::mutex                mu;
        std::condition_variable   cv;
        bool                      accepted      = false;
        bool                      rejected      = false;
        bool                      caller_closed = false;
        bool                      callee_closed = false;
        std::deque<uint8_t>       caller_to_callee;
        std::deque<uint8_t>       callee_to_caller;
        std::atomic<size_t>       caller_backlog_override{0};
        std::atomic<size_t>       callee_backlog_override{0};
    };

    class EndpointStream final : public PeerSessionStream {
    public:
        EndpointStream(std::shared_ptr<SharedSessionPipe> pipe, bool is_caller) noexcept
            : pipe_(std::move(pipe)), is_caller_(is_caller) {}

        ~EndpointStream() override { close(); }

        ithaca::ap::control::Id16 sessionId() const noexcept override { return pipe_->session_id; }

        DeviceId peerDeviceId() const noexcept override {
            return is_caller_ ? pipe_->callee_dev : pipe_->caller_dev;
        }

        std::optional<UserFp> peerAccountFp() const noexcept override {
            const auto self_fp = is_caller_ ? pipe_->caller_fp : pipe_->callee_fp;
            const auto peer_fp = is_caller_ ? pipe_->callee_fp : pipe_->caller_fp;
            if (self_fp.has_value() && peer_fp.has_value() && *self_fp == *peer_fp) {
                return std::nullopt;  // own-account sibling device
            }
            return peer_fp;
        }

        Status waitOpen(int timeout_ms) override {
            std::unique_lock<std::mutex> lk(pipe_->mu);
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(std::max(1, timeout_ms));
            const bool done = pipe_->cv.wait_until(lk, deadline, [&]() {
                return pipe_->accepted || pipe_->rejected || pipe_->caller_closed || pipe_->callee_closed;
            });
            if (!done) return makeError(ErrorCode::Timeout, "loopback session waitOpen timeout");
            if (pipe_->rejected) return makeError(ErrorCode::VerificationFailed, "loopback session rejected");
            if (!pipe_->accepted) return makeError(ErrorCode::Io, "loopback session closed before accept");
            return okStatus();
        }

        Status send(ByteView data) override {
            std::lock_guard<std::mutex> lk(pipe_->mu);
            if (pipe_->caller_closed || pipe_->callee_closed || pipe_->rejected) {
                return makeError(ErrorCode::Io, "loopback stream closed");
            }
            auto& dst = is_caller_ ? pipe_->caller_to_callee : pipe_->callee_to_caller;
            dst.insert(dst.end(), data.begin(), data.end());
            pipe_->cv.notify_all();
            return okStatus();
        }

        ithaca::ap::device::Session::Received receive(int timeout_ms) override {
            ithaca::ap::device::Session::Received out;
            std::unique_lock<std::mutex> lk(pipe_->mu);
            auto& src = is_caller_ ? pipe_->callee_to_caller : pipe_->caller_to_callee;
            if (src.empty() && timeout_ms > 0) {
                pipe_->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms), [&]() {
                    return !src.empty() || pipe_->caller_closed || pipe_->callee_closed || pipe_->rejected;
                });
            }
            if (!src.empty()) {
                const size_t n = std::min<size_t>(src.size(), 65536);
                out.data.assign(src.begin(), src.begin() + static_cast<std::ptrdiff_t>(n));
                src.erase(src.begin(), src.begin() + static_cast<std::ptrdiff_t>(n));
            }
            const bool peer_closed = is_caller_ ? pipe_->callee_closed : pipe_->caller_closed;
            const bool self_closed = is_caller_ ? pipe_->caller_closed : pipe_->callee_closed;
            if (src.empty() && (peer_closed || self_closed || pipe_->rejected)) {
                out.closed = true;
            }
            return out;
        }

        size_t sendBacklogBytes() const noexcept override {
            return is_caller_
                       ? pipe_->caller_backlog_override.load(std::memory_order_acquire)
                       : pipe_->callee_backlog_override.load(std::memory_order_acquire);
        }

        void close() override {
            std::lock_guard<std::mutex> lk(pipe_->mu);
            if (is_caller_) pipe_->caller_closed = true;
            else pipe_->callee_closed = true;
            pipe_->cv.notify_all();
        }

    private:
        std::shared_ptr<SharedSessionPipe> pipe_;
        bool                               is_caller_ = false;
    };

    void registerNode(const DeviceId& dev_id, UserFp account_fp, int slow_offline_delay_ms = 0) {
        std::lock_guard<std::mutex> lk(mu_);
        auto& n                 = nodes_[dev_id];
        if (!n) n               = std::make_shared<NodeMailbox>();
        n->account_fp           = account_fp;
        n->slow_offline_delay_ms = slow_offline_delay_ms;
    }

    void updateNodeAccountFp(const DeviceId& dev_id, UserFp account_fp) {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = nodes_.find(dev_id); it != nodes_.end() && it->second) {
            it->second->account_fp = account_fp;
        }
    }

    void pushEvent(const DeviceId& target_dev, ithaca::ap::device::Event ev) {
        std::shared_ptr<NodeMailbox> mb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = nodes_.find(target_dev);
            if (it != nodes_.end()) mb = it->second;
        }
        if (!mb) return;
        {
            std::lock_guard<std::mutex> elk(mb->mu);
            mb->events.push_back(std::move(ev));
        }
        mb->cv.notify_all();
    }

    void setSimulatedBacklogBetween(const DeviceId& from_dev, const DeviceId& to_dev, size_t backlog_bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        backlog_overrides_[{from_dev, to_dev}] = backlog_bytes;
        for (auto& pipe : all_pipes_) {
            if (pipe->caller_dev == from_dev && pipe->callee_dev == to_dev) {
                pipe->caller_backlog_override.store(backlog_bytes, std::memory_order_release);
            } else if (pipe->callee_dev == from_dev && pipe->caller_dev == to_dev) {
                pipe->callee_backlog_override.store(backlog_bytes, std::memory_order_release);
            }
        }
    }

    size_t rejectedSessionCount() const {
        return rejected_count_.load(std::memory_order_acquire);
    }

    Result<std::unique_ptr<PeerSessionStream>> connectFromDevice(
        const DeviceId& caller_dev, const DeviceId& callee_dev,
        std::string_view application, int timeout_ms) {
        std::shared_ptr<NodeMailbox> caller_mb;
        std::shared_ptr<NodeMailbox> callee_mb;
        size_t caller_backlog = 0;
        size_t callee_backlog = 0;
        ithaca::ap::control::Id16 sid{};
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (auto it = nodes_.find(caller_dev); it != nodes_.end()) caller_mb = it->second;
            if (auto it = nodes_.find(callee_dev); it != nodes_.end()) callee_mb = it->second;
            const uint64_t seq = next_sid_.fetch_add(1, std::memory_order_relaxed);
            for (int i = 0; i < 8; ++i) {
                sid[15 - i] = static_cast<uint8_t>((seq >> (i * 8)) & 0xFFu);
            }
            if (auto bit = backlog_overrides_.find({caller_dev, callee_dev}); bit != backlog_overrides_.end()) {
                caller_backlog = bit->second;
            }
            if (auto bit = backlog_overrides_.find({callee_dev, caller_dev}); bit != backlog_overrides_.end()) {
                callee_backlog = bit->second;
            }
        }
        if (!callee_mb) {
            return makeError(ErrorCode::NotFound, "target device offline");
        }
        if (callee_mb->slow_offline_delay_ms > 0) {
            std::this_thread::sleep_for(
                std::chrono::milliseconds(std::min(timeout_ms, callee_mb->slow_offline_delay_ms)));
            return makeError(ErrorCode::Timeout, "simulated slow offline peer timeout");
        }

        auto pipe         = std::make_shared<SharedSessionPipe>();
        pipe->session_id  = sid;
        pipe->caller_dev  = caller_dev;
        pipe->caller_fp   = caller_mb ? std::optional<UserFp>(caller_mb->account_fp) : std::nullopt;
        pipe->callee_dev  = callee_dev;
        pipe->callee_fp   = callee_mb->account_fp;
        pipe->caller_backlog_override.store(caller_backlog, std::memory_order_release);
        pipe->callee_backlog_override.store(callee_backlog, std::memory_order_release);

        {
            std::lock_guard<std::mutex> lk(mu_);
            pending_incoming_[sid] = pipe;
            all_pipes_.push_back(pipe);
        }

        pushEvent(callee_dev, ithaca::ap::device::IncomingSession{
            sid, caller_dev, "loopback", std::string(application)});
        return std::unique_ptr<PeerSessionStream>(std::make_unique<EndpointStream>(pipe, /*is_caller=*/true));
    }

    LoopbackTransportHooks makeHooksFor(const DeviceId& self_dev) {
        LoopbackTransportHooks hooks;
        hooks.wait_events = [this, self_dev](int timeout_ms) -> std::vector<ithaca::ap::device::Event> {
            std::shared_ptr<NodeMailbox> mb;
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto it = nodes_.find(self_dev);
                if (it != nodes_.end()) mb = it->second;
            }
            if (!mb) return {};
            std::unique_lock<std::mutex> elk(mb->mu);
            if (mb->events.empty() && timeout_ms > 0) {
                mb->cv.wait_for(elk, std::chrono::milliseconds(timeout_ms), [&]() {
                    return !mb->events.empty();
                });
            }
            std::vector<ithaca::ap::device::Event> out;
            out.swap(mb->events);
            return out;
        };

        hooks.connect_to = [this, self_dev](const DeviceId& peer_dev, std::string_view app, int timeout_ms)
            -> Result<std::unique_ptr<PeerSessionStream>> {
            return connectFromDevice(self_dev, peer_dev, app, timeout_ms);
        };

        hooks.accept_incoming = [this](const ithaca::ap::control::Id16& sid)
            -> Result<std::unique_ptr<PeerSessionStream>> {
            std::shared_ptr<SharedSessionPipe> pipe;
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto it = pending_incoming_.find(sid);
                if (it == pending_incoming_.end()) {
                    return makeError(ErrorCode::NotFound, "unknown incoming session_id");
                }
                pipe = it->second;
                pending_incoming_.erase(it);
            }
            {
                std::lock_guard<std::mutex> plk(pipe->mu);
                pipe->accepted = true;
            }
            pipe->cv.notify_all();
            return std::unique_ptr<PeerSessionStream>(
                std::make_unique<EndpointStream>(pipe, /*is_caller=*/false));
        };

        hooks.reject_incoming = [this](const ithaca::ap::control::Id16& sid) -> Status {
            std::shared_ptr<SharedSessionPipe> pipe;
            {
                std::lock_guard<std::mutex> lk(mu_);
                auto it = pending_incoming_.find(sid);
                if (it != pending_incoming_.end()) {
                    pipe = it->second;
                    pending_incoming_.erase(it);
                }
            }
            rejected_count_.fetch_add(1, std::memory_order_acq_rel);
            if (pipe) {
                {
                    std::lock_guard<std::mutex> plk(pipe->mu);
                    pipe->rejected = true;
                }
                pipe->cv.notify_all();
            }
            return okStatus();
        };
        return hooks;
    }

private:
    struct NodeMailbox {
        UserFp                                  account_fp{};
        int                                     slow_offline_delay_ms = 0;
        std::mutex                              mu;
        std::condition_variable                 cv;
        std::vector<ithaca::ap::device::Event>  events;
    };

    mutable std::mutex                                                         mu_;
    std::atomic<uint64_t>                                                      next_sid_{1};
    std::atomic<size_t>                                                        rejected_count_{0};
    std::map<DeviceId, std::shared_ptr<NodeMailbox>>                           nodes_;
    std::map<ithaca::ap::control::Id16, std::shared_ptr<SharedSessionPipe>>    pending_incoming_;
    std::vector<std::shared_ptr<SharedSessionPipe>>                            all_pipes_;
    std::map<std::pair<DeviceId, DeviceId>, size_t>                            backlog_overrides_;
};

struct AccountIdentityFixture {
    ithaca::crypto::P256KeyPair  user_kp;
    UserFp                       user_fp{};
    std::string                  user_id;
    std::vector<uint8_t>         signed_device_list;
    std::vector<uint8_t>         list_bytes;

    static AccountIdentityFixture createSingle(ithaca::crypto::DeviceKeys& dk, const std::string& dev_name) {
        AccountIdentityFixture f;
        f.user_kp = ithaca::crypto::p256GenerateKeyPair().take();
        f.user_fp = ithaca::ap::secure::userKeyFingerprint(f.user_kp.public_key).take();
        f.user_id = "u_" + hexBytes(ByteView(f.user_fp.data(), 16));

        ithaca::ap::identity::NewDevice nd;
        nd.name                    = dev_name;
        nd.device_class            = ithaca::ap::identity::DeviceClass::Computer;
        nd.signing_key             = dk.signingPublicKey();
        nd.key_agreement_key       = dk.keyAgreementPublicKey();
        nd.key_agreement_signature = ithaca::ap::secure::signKeyAgreementKey(dk).take();

        auto sdl = ithaca::ap::identity::createFirstDeviceList(
            f.user_id, "apchat", nd, 1750000000ull, f.user_kp.private_key.view());
        REQUIRE(sdl.ok());
        f.signed_device_list = std::move(sdl.value().signed_device_list);
        f.list_bytes         = std::move(sdl.value().list_bytes);
        return f;
    }

    void addSecondDevice(ithaca::crypto::DeviceKeys& dk2, const std::string& dev_name) {
        ithaca::ap::identity::NewDevice nd2;
        nd2.name                    = dev_name;
        nd2.device_class            = ithaca::ap::identity::DeviceClass::Phone;
        nd2.signing_key             = dk2.signingPublicKey();
        nd2.key_agreement_key       = dk2.keyAgreementPublicKey();
        nd2.key_agreement_signature = ithaca::ap::secure::signKeyAgreementKey(dk2).take();

        auto sdl2 = ithaca::ap::identity::addDeviceToList(
            list_bytes, nd2, 1750000010ull, user_kp.private_key.view());
        REQUIRE(sdl2.ok());
        signed_device_list = std::move(sdl2.value().signed_device_list);
        list_bytes         = std::move(sdl2.value().list_bytes);
    }
};

struct LiveLoopNode {
    TempDir                                     store_dir;
    TempDir                                     prof_dir;
    std::shared_ptr<ithaca::crypto::DeviceKeys> keys;
    std::unique_ptr<ChatServiceV2>              svc;
    std::unique_ptr<IthacaTransportAdapter>     adapter;

    LiveLoopNode(LoopbackRelayHub& hub, uint8_t mk_seed,
                 const std::optional<AccountIdentityFixture>& account = std::nullopt,
                 size_t watermark_bytes = kAntiHolBacklogWatermarkBytes) {
        auto k = ithaca::crypto::SoftwareDeviceKeys::generate();
        REQUIRE(k.ok());
        keys = std::shared_ptr<ithaca::crypto::DeviceKeys>(k.take());

        ChatServiceV2Config scfg;
        scfg.store_dir                   = store_dir.path.string();
        scfg.master_key                  = makeMasterKey(mk_seed);
        scfg.shared_device_keys          = keys;
        scfg.big_blob_rate_bytes_per_sec = 64ull * 1024 * 1024;
        scfg.big_blob_burst_bytes        = 16ull * 1024 * 1024;
        if (account.has_value()) {
            scfg.self_user_id            = account->user_id;
            scfg.self_user_fp            = account->user_fp;
            scfg.self_user_public_key    = account->user_kp.public_key;
            scfg.self_user_private_key   = account->user_kp.private_key.clone();
            scfg.self_signed_device_list = account->signed_device_list;
        }
        svc = ChatServiceV2::open(std::move(scfg)).take();
        REQUIRE(svc->start().ok());

        hub.registerNode(svc->deviceId(), svc->selfUserFp());

        IthacaTransportConfig tcfg;
        tcfg.profile_dir                   = prof_dir.path.string();
        tcfg.allow_software_keys_for_tests = true;
        tcfg.anti_hol_watermark_bytes      = watermark_bytes;
        tcfg.connect_timeout_ms            = 1000;
        tcfg.loopback_hooks                = hub.makeHooksFor(svc->deviceId());
        adapter = IthacaTransportAdapter::open(*svc, std::move(tcfg)).take();
    }

    ~LiveLoopNode() {
        if (adapter) {
            adapter->disconnect();
            adapter.reset();
        }
        if (svc) {
            (void)svc->close();
        }
    }
};

bool waitUntil(const std::function<bool()>& pred, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

void pairLiveContacts(LiveLoopNode& a, const std::string& name_a,
                      LiveLoopNode& b, const std::string& name_b) {
    auto inv  = a.svc->createInvite(name_a);
    REQUIRE(inv.ok());
    auto acc  = b.svc->acceptInvite(inv.value().uri, inv.value().box_a, name_b);
    REQUIRE(acc.ok());
    auto comp_a = a.svc->completeInvite(inv.value().handle, acc.value().box_b);
    REQUIRE(comp_a.ok());
    auto comp_b = b.svc->completeInvite(acc.value().handle);
    REQUIRE(comp_b.ok());
    REQUIRE(a.svc->verifyContactSafetyCode(b.svc->selfUserFp(), comp_a.value().safety_code_formatted).ok());
    REQUIRE(b.svc->verifyContactSafetyCode(a.svc->selfUserFp(), comp_b.value().safety_code_formatted).ok());
}

}  // namespace

TEST_CASE("v2_transport: C-01/H-02 ziva background relacni smycka, skutecna identita uctu, fail-closed neznamy peer, 3-chunk blob & anti-HoL watermark") {
    LoopbackRelayHub hub;

    // 1. H-02: Alice startuje bez registrovane identity, po RegistrationCompleted prejde na skutecny user_id + account_fp!
    LiveLoopNode alice(hub, 0x71);
    auto bob_keys_probe = ithaca::crypto::SoftwareDeviceKeys::generate().take();
    (void)bob_keys_probe;

    const auto alice_acc = AccountIdentityFixture::createSingle(*alice.keys, "AliceMac");
    REQUIRE(alice.adapter->connect().ok());

    hub.pushEvent(alice.svc->deviceId(),
                  ithaca::ap::device::RegistrationCompleted{alice_acc.user_id, alice_acc.user_fp});
    hub.updateNodeAccountFp(alice.svc->deviceId(), alice_acc.user_fp);

    bool saw_reg_completed = false;
    bool saw_gw_changed    = false;
    REQUIRE(waitUntil([&]() {
        for (const auto& ev : alice.svc->drainEvents()) {
            if (const auto* re = std::get_if<RegistrationUpdatedEvent>(&ev)) {
                if (re->state == "completed" && re->user_id == alice_acc.user_id) saw_reg_completed = true;
            }
            if (std::holds_alternative<GatewayChangedEvent>(ev)) saw_gw_changed = true;
        }
        return alice.svc->selfUserId() == alice_acc.user_id &&
               alice.svc->selfUserFp() == alice_acc.user_fp &&
               saw_reg_completed && saw_gw_changed;
    }));
    REQUIRE(alice.svc->setSelfAccountIdentity(alice_acc.user_id, alice_acc.user_fp,
                                              alice_acc.user_kp.public_key, alice_acc.signed_device_list).ok());

    // 2. Fail-closed neznamy/neovereny peer (Mallory): prichozi "chat" relace MUSI byt odmitnuta a vyemitovat security_alert!
    const DeviceId mallory_dev = ithaca::ap::secure::deviceIdOf(
        ithaca::crypto::SoftwareDeviceKeys::generate().take()->signingPublicKey()).take();
    hub.registerNode(mallory_dev, makeFp(0xFE));
    auto mallory_conn = hub.connectFromDevice(mallory_dev, alice.svc->deviceId(), "chat", 1000);
    REQUIRE(mallory_conn.ok());
    const Status mallory_open = mallory_conn.value()->waitOpen(1500);
    CHECK_FALSE(mallory_open.ok());
    CHECK(hub.rejectedSessionCount() >= 1);
    CHECK(alice.adapter->activePeerSessionCount() == 0);

    bool saw_unverified_alert = false;
    REQUIRE(waitUntil([&]() {
        for (const auto& ev : alice.svc->drainEvents()) {
            if (const auto* sa = std::get_if<SecurityAlertEvent>(&ev)) {
                if (sa->subcode == "unverified_peer_rejected") saw_unverified_alert = true;
            }
        }
        return saw_unverified_alert;
    }));

    // 3. Zive E2EE spojeni Alice <-> Bob pres background pump vlakno IthacaTransportAdapteru!
    auto bob_tmp_dk = ithaca::crypto::SoftwareDeviceKeys::generate().take();
    (void)bob_tmp_dk;
    LiveLoopNode bob(hub, 0x72);
    const auto bob_acc = AccountIdentityFixture::createSingle(*bob.keys, "BobMac");
    REQUIRE(bob.svc->setSelfAccountIdentity(bob_acc.user_id, bob_acc.user_fp,
                                            bob_acc.user_kp.public_key, bob_acc.signed_device_list).ok());
    hub.updateNodeAccountFp(bob.svc->deviceId(), bob_acc.user_fp);
    REQUIRE(bob.adapter->connect().ok());

    pairLiveContacts(alice, "Alice", bob, "Bob");
    const ConversationId dm_conv = contactConversationIdV2(alice_acc.user_fp, bob_acc.user_fp).take();

    // 3a. Textova zprava Alice -> Bob (automaticky connectTo + Hello/Sync + MessageFrameV2).
    REQUIRE(alice.svc->sendText(dm_conv, "Ziva E2EE zprava pres C-01 loop!").ok());
    REQUIRE(waitUntil([&]() {
        auto h = bob.svc->historyPage(dm_conv, 10);
        return h.ok() && !h.value().messages.empty();
    }));

    // 3b. Read receipt (markRead na Bobovi -> DeliveryUpdatedEvent na Alici).
    (void)alice.svc->drainEvents();
    REQUIRE(bob.svc->markRead(dm_conv).ok());
    bool alice_got_read = false;
    REQUIRE(waitUntil([&]() {
        for (const auto& ev : alice.svc->drainEvents()) {
            if (const auto* du = std::get_if<DeliveryUpdatedEvent>(&ev)) {
                if (du->conv_id == dm_conv && du->peer_device_id == bob.svc->deviceId() && du->read_seq >= 1) {
                    alice_got_read = true;
                }
            }
        }
        return alice_got_read;
    }));

    // 3c. Sdilena poznamka (Scratchpad) Bob -> Alice.
    PadId pad_id{};
    pad_id.fill(0x33);
    REQUIRE(bob.svc->commitScratchpadWord(dm_conv, pad_id, "Zivy pad", " Nakupni seznam ").ok());
    REQUIRE(waitUntil([&]() {
        auto pads = alice.svc->listScratchpads(dm_conv);
        return pads.ok() && pads.value().size() == 1 && pads.value()[0].text == " Nakupni seznam ";
    }));

    // 3d. Sdilena pripominka (Reminder) Alice offer -> Bob accept -> Alice vidi Accepted!
    ReminderId rem_id{};
    rem_id.fill(0x44);
    REQUIRE(alice.svc->offerReminder(dm_conv, 1800000100000ull, "Odpoledni sraz", 0, rem_id, 1800000000000ull).ok());
    REQUIRE(waitUntil([&]() {
        return !bob.svc->listReminders(dm_conv).empty();
    }));
    REQUIRE(bob.svc->applyReminderOp(dm_conv, rem_id, ReminderOp::Accept, 1800000005000ull).ok());
    REQUIRE(waitUntil([&]() {
        auto rs = alice.svc->listReminders(dm_conv);
        return !rs.empty() && rs[0].state == ReminderState::Accepted;
    }));

    // 3e. Streamovana 130 KiB (3-chunk) sifrovana priloha + anti_hol_watermark_bytes ochrana proti HoL blokovani!
    std::vector<uint8_t> blob_data(130 * 1024);
    for (size_t i = 0; i < blob_data.size(); ++i) {
        blob_data[i] = static_cast<uint8_t>((i * 41u + 19u) & 0xFFu);
    }

    // Nasimulujeme zaplneny odchozi buffer (>= 64 KiB watermark): P3/P4 BlobChunky se musi pozdrzet,
    // ale P1 urgentni textova zprava MUSI projit okamzite bez HoL blokovani!
    hub.setSimulatedBacklogBetween(alice.svc->deviceId(), bob.svc->deviceId(), 128 * 1024);

    (void)bob.svc->drainEvents();
    auto att = alice.svc->importAndSendAttachment(dm_conv, blob_data, "application/octet-stream",
                                                  "velka_priloha.bin", "130 KiB priloha");
    REQUIRE(att.ok());
    const BlobId blob_id = att.value().blob.blob_id;

    // Pockame, az Bob zpracuje descriptor prilohy a odesle BlobRequestFrameV2 k Alici.
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    CHECK_FALSE(bob.svc->hasBlob(blob_id).value());

    REQUIRE(alice.svc->sendText(dm_conv, "Urgentni P1 zprava behem ucpaneho backlogu").ok());
    REQUIRE(waitUntil([&]() {
        auto h = bob.svc->historyPage(dm_conv, 20);
        if (!h.ok()) return false;
        for (const auto& m : h.value().messages) {
            if (m.frame.kind == "text.1") {
                auto dec = ithaca::ap::codec::decodeCbor(m.frame.payload_cbor);
                if (dec.ok() && dec.value().isMap()) {
                    if (const auto* t = dec.value().find("text");
                        t && t->isText() && t->asText() == "Urgentni P1 zprava behem ucpaneho backlogu") {
                        return true;
                    }
                }
            }
        }
        return false;
    }));
    // Dokud je backlog >= watermark, P3/P4 chunky prilohy se stale drzi na Alici!
    CHECK_FALSE(bob.svc->hasBlob(blob_id).value());

    // Uvolnime backlog -> vsechny 3 chunky (48 + 48 + 34 KiB) protecou, Bob overi SHA-256 a vyemituje BlobReadyEvent!
    hub.setSimulatedBacklogBetween(alice.svc->deviceId(), bob.svc->deviceId(), 0);

    bool saw_blob_ready = false;
    REQUIRE(waitUntil([&]() {
        for (const auto& ev : bob.svc->drainEvents()) {
            if (const auto* br = std::get_if<BlobReadyEvent>(&ev)) {
                if (br->blob_id == blob_id && br->size_bytes == blob_data.size()) {
                    saw_blob_ready = true;
                }
            }
        }
        return saw_blob_ready && bob.svc->hasBlob(blob_id).value();
    }));

    std::vector<uint8_t> bob_blob_read(blob_data.size());
    auto nread = bob.svc->readBlobAt(blob_id, 0, bob_blob_read);
    REQUIRE(nread.ok());
    CHECK(nread.value() == blob_data.size());
    CHECK(bob_blob_read == blob_data);
}

TEST_CASE("v2_transport: M-05 multi-peer & multi-device fan-out bez vyhladoveni (Alice + Bob-1 + Bob-2 + Carol + pomaly offline Dave)") {
    LoopbackRelayHub hub;

    // Vytvorime 4 ziva zarizeni: Alice (1), Bob (2 zarizeni pod 1 uctem: Bob-1 a Bob-2), Carol (1).
    auto dk_alice = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    auto dk_bob1  = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    auto dk_bob2  = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    auto dk_carol = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());
    auto dk_dave  = std::shared_ptr<ithaca::crypto::DeviceKeys>(ithaca::crypto::SoftwareDeviceKeys::generate().take());

    const auto alice_acc = AccountIdentityFixture::createSingle(*dk_alice, "AliceDesktop");
    auto bob_acc         = AccountIdentityFixture::createSingle(*dk_bob1, "BobDesktop");
    bob_acc.addSecondDevice(*dk_bob2, "BobPhone");
    const auto carol_acc = AccountIdentityFixture::createSingle(*dk_carol, "CarolLaptop");
    const auto dave_acc  = AccountIdentityFixture::createSingle(*dk_dave, "DaveOffline");

    auto openManagedNode = [&](std::shared_ptr<ithaca::crypto::DeviceKeys> dk,
                               const AccountIdentityFixture& acc, uint8_t seed,
                               TempDir& sdir, TempDir& pdir) {
        ChatServiceV2Config scfg;
        scfg.store_dir                   = sdir.path.string();
        scfg.master_key                  = makeMasterKey(seed);
        scfg.shared_device_keys          = dk;
        scfg.self_user_id                = acc.user_id;
        scfg.self_user_fp                = acc.user_fp;
        scfg.self_user_public_key        = acc.user_kp.public_key;
        scfg.self_user_private_key       = acc.user_kp.private_key.clone();
        scfg.self_signed_device_list     = acc.signed_device_list;
        scfg.big_blob_rate_bytes_per_sec = 64ull * 1024 * 1024;
        scfg.big_blob_burst_bytes        = 16ull * 1024 * 1024;
        auto svc = ChatServiceV2::open(std::move(scfg)).take();
        REQUIRE(svc->start().ok());
        hub.registerNode(svc->deviceId(), acc.user_fp);

        IthacaTransportConfig tcfg;
        tcfg.profile_dir                   = pdir.path.string();
        tcfg.allow_software_keys_for_tests = true;
        tcfg.connect_timeout_ms            = 800;
        tcfg.loopback_hooks                = hub.makeHooksFor(svc->deviceId());
        auto adp = IthacaTransportAdapter::open(*svc, std::move(tcfg)).take();
        return std::make_pair(std::move(svc), std::move(adp));
    };

    TempDir s_alice, p_alice, s_bob1, p_bob1, s_bob2, p_bob2, s_carol, p_carol;
    auto [alice_svc, alice_adp] = openManagedNode(dk_alice, alice_acc, 0x81, s_alice, p_alice);
    auto [bob1_svc,  bob1_adp]  = openManagedNode(dk_bob1,  bob_acc,   0x82, s_bob1,  p_bob1);
    auto [bob2_svc,  bob2_adp]  = openManagedNode(dk_bob2,  bob_acc,   0x83, s_bob2,  p_bob2);
    auto [carol_svc, carol_adp] = openManagedNode(dk_carol, carol_acc, 0x84, s_carol, p_carol);

    // Dave je registrovany jako pomaly/offline peer (350 ms blokujici connect timeout),
    // aby se overilo, ze bounded connector pool nikdy nezablokuje aktivni peery!
    const DeviceId dave_dev_id = ithaca::ap::secure::deviceIdOf(dk_dave->signingPublicKey()).take();
    hub.registerNode(dave_dev_id, dave_acc.user_fp, /*slow_offline_delay_ms=*/350);

    // Sparujeme:
    //   Alice <-> Bob (oba Bob-1 i Bob-2 jsou v bob_acc.signed_device_list!)
    //   Alice <-> Carol
    //   Bob   <-> Carol (pro skupinovy gossip)
    //   Alice -> Dave (offline kontakt)
    auto pairServices = [](ChatServiceV2& a, const std::string& na,
                           ChatServiceV2& b, const std::string& nb) {
        auto inv = a.createInvite(na);
        REQUIRE(inv.ok());
        auto acc = b.acceptInvite(inv.value().uri, inv.value().box_a, nb);
        REQUIRE(acc.ok());
        auto ca = a.completeInvite(inv.value().handle, acc.value().box_b);
        REQUIRE(ca.ok());
        auto cb = b.completeInvite(acc.value().handle);
        REQUIRE(cb.ok());
        REQUIRE(a.verifyContactSafetyCode(b.selfUserFp(), ca.value().safety_code_formatted).ok());
        REQUIRE(b.verifyContactSafetyCode(a.selfUserFp(), cb.value().safety_code_formatted).ok());
    };

    pairServices(*alice_svc, "Alice", *bob1_svc, "Bob");
    // Bob-2 dostane kontakt Alice (stejny Bobuv ucet).
    pairServices(*alice_svc, "Alice", *bob2_svc, "Bob");
    pairServices(*alice_svc, "Alice", *carol_svc, "Carol");
    pairServices(*bob1_svc,  "Bob",   *carol_svc, "Carol");
    pairServices(*bob2_svc,  "Bob",   *carol_svc, "Carol");

    // Pridame offline Davea do Alicinych kontaktu + zarizeni.
    {
        ContactRecord dave_c;
        dave_c.user_fp      = dave_acc.user_fp;
        dave_c.display_name = "Dave";
        dave_c.key_verified = true;
        dave_c.user_public_key.assign(dave_acc.user_kp.public_key.begin(), dave_acc.user_kp.public_key.end());
        dave_c.signed_device_list = dave_acc.signed_device_list;
        REQUIRE(alice_svc->upsertContact(dave_c).ok());
        REQUIRE(alice_svc->setContactDevices(
            dave_acc.user_fp, {ContactDeviceRecord{dave_acc.user_fp, dave_dev_id, dk_dave->signingPublicKey()}}).ok());
    }

    // Overime, ze Alice vidi OBA Bobovy telefony/pocitace (Bob-1 i Bob-2) ve svem adresari zarizeni!
    {
        auto adevs = alice_svc->listAllContactDevices();
        REQUIRE(adevs.ok());
        size_t bob_dev_cnt = 0;
        for (const auto& d : adevs.value()) {
            if (d.user_fp == bob_acc.user_fp) ++bob_dev_cnt;
        }
        CHECK(bob_dev_cnt == 2);
        CHECK(bob1_svc->ownAccountDevices().size() == 2);
        CHECK(bob2_svc->ownAccountDevices().size() == 2);
    }

    // Spustime zive background transport pumpy na vsech 4 online uzlech!
    REQUIRE(alice_adp->connect().ok());
    REQUIRE(bob1_adp->connect().ok());
    REQUIRE(bob2_adp->connect().ok());
    REQUIRE(carol_adp->connect().ok());

    const ConversationId conv_ab = contactConversationIdV2(alice_acc.user_fp, bob_acc.user_fp).take();
    const ConversationId conv_ac = contactConversationIdV2(alice_acc.user_fp, carol_acc.user_fp).take();
    const ConversationId conv_ad = contactConversationIdV2(alice_acc.user_fp, dave_acc.user_fp).take();
    const ConversationId bob_self = selfConversationIdV2(bob_acc.user_fp).take();

    // 1. Nejprve posleme zpravu offline Daveovi (zamestna jeden connector worker), a HNED pote
    //    posleme 1:1 zpravy, scratchpady, pripominky a prilohu Bobovi (2 zarizeni) i Carol!
    REQUIRE(alice_svc->sendText(conv_ad, "Zprava pro offline Davea").ok());
    REQUIRE(alice_svc->sendText(conv_ab, "Ahoj Bobe na obe zarizeni!").ok());
    REQUIRE(alice_svc->sendText(conv_ac, "Ahoj Carol jen pro tebe!").ok());

    PadId pad_ab{}, pad_ac{};
    pad_ab.fill(0xA1);
    pad_ac.fill(0xC1);
    REQUIRE(alice_svc->commitScratchpadWord(conv_ab, pad_ab, "BobPad", "Sdileno s Bobem ").ok());
    REQUIRE(alice_svc->commitScratchpadWord(conv_ac, pad_ac, "CarolPad", "Sdileno s Carol ").ok());

    ReminderId rem_ab{};
    rem_ab.fill(0xB1);
    REQUIRE(alice_svc->offerReminder(conv_ab, 1850000100000ull, "Bobuv budik", 0, rem_ab, 1850000000000ull).ok());

    std::vector<uint8_t> dm_blob(60000, 0x4B);
    auto dm_att = alice_svc->importAndSendAttachment(conv_ab, dm_blob, "application/octet-stream", "bob.dat", "Bob blob");
    REQUIRE(dm_att.ok());

    // OBA Bob-1 i Bob-2 musi dostat 100 % 1:1 dat od Alice, a Carol dostane sve 1:1 data (bez uniku conv_ab k Carol!).
    const bool dm_ok = waitUntil([&]() {
        const auto p1 = bob1_svc->listScratchpads(conv_ab);
        const auto p2 = bob2_svc->listScratchpads(conv_ab);
        const auto pc = carol_svc->listScratchpads(conv_ac);
        return p1.ok() && p1.value().size() == 1 &&
               p2.ok() && p2.value().size() == 1 &&
               pc.ok() && pc.value().size() == 1 &&
               !bob1_svc->listReminders(conv_ab).empty() &&
               !bob2_svc->listReminders(conv_ab).empty() &&
               bob1_svc->hasBlob(dm_att.value().blob.blob_id).value() &&
               bob2_svc->hasBlob(dm_att.value().blob.blob_id).value();
    }, 3000);
    if (!dm_ok) {
        MESSAGE("bob1 pads=", bob1_svc->listScratchpads(conv_ab).value().size(),
                " bob2 pads=", bob2_svc->listScratchpads(conv_ab).value().size(),
                " carol pads=", carol_svc->listScratchpads(conv_ac).value().size(),
                " bob1 rems=", bob1_svc->listReminders(conv_ab).size(),
                " bob2 rems=", bob2_svc->listReminders(conv_ab).size(),
                " bob1 blob=", bob1_svc->hasBlob(dm_att.value().blob.blob_id).value(),
                " bob2 blob=", bob2_svc->hasBlob(dm_att.value().blob.blob_id).value(),
                " alice active=", alice_adp->activePeerSessionCount(),
                " bob1 active=", bob1_adp->activePeerSessionCount(),
                " bob2 active=", bob2_adp->activePeerSessionCount(),
                " carol active=", carol_adp->activePeerSessionCount());
    }
    REQUIRE(dm_ok);

    // Carol NESMI mit zadnou zpravu ani blob z konverzace Alice<->Bob!
    CHECK(carol_svc->historyPage(conv_ab, 10).value().messages.empty());
    CHECK_FALSE(carol_svc->hasBlob(dm_att.value().blob.blob_id).value());

    // 2. Multi-device own-account sync: Bob-1 posle odpoved Alici + poznamku do Bobova Self chatu ->
    //    dostane to jak Alice (conv_ab), tak Bob-2 (conv_ab I bob_self)!
    REQUIRE(bob1_svc->sendText(conv_ab, "Odpoved z Bob-1").ok());
    REQUIRE(bob1_svc->sendText(bob_self, "Soukroma poznamka Bob-1 -> Bob-2").ok());

    REQUIRE(waitUntil([&]() {
        auto h_b2_self = bob2_svc->historyPage(bob_self, 10);
        auto h_b2_ab   = bob2_svc->historyPage(conv_ab, 20);
        auto h_a_ab    = alice_svc->historyPage(conv_ab, 20);
        if (!h_b2_self.ok() || h_b2_self.value().messages.empty()) return false;
        auto hasText = [](const HistoryPageResult& page, std::string_view needle) {
            for (const auto& m : page.messages) {
                if (m.frame.kind != "text.1") continue;
                auto d = ithaca::ap::codec::decodeCbor(m.frame.payload_cbor);
                if (d.ok() && d.value().isMap()) {
                    if (const auto* t = d.value().find("text"); t && t->isText() && t->asText() == needle) {
                        return true;
                    }
                }
            }
            return false;
        };
        return hasText(h_b2_ab.value(), "Odpoved z Bob-1") &&
               hasText(h_a_ab.value(), "Odpoved z Bob-1");
    }, 8000));

    // Read receipt z Bob-2 dorazi k Alici.
    (void)alice_svc->drainEvents();
    REQUIRE(bob2_svc->markRead(conv_ab).ok());
    bool got_b2_read = false;
    REQUIRE(waitUntil([&]() {
        for (const auto& ev : alice_svc->drainEvents()) {
            if (const auto* du = std::get_if<DeliveryUpdatedEvent>(&ev)) {
                if (du->conv_id == conv_ab && du->peer_device_id == bob2_svc->deviceId() && du->read_seq >= 1) {
                    got_b2_read = true;
                }
            }
        }
        return got_b2_read;
    }));

    // 3. 3clenna skupina (Alice + Bob + Carol): 100 % fan-out na VSECHNA 3 vzdalena zarizeni (Bob-1, Bob-2, Carol)!
    GroupMember gm_bob{bob_acc.user_fp, bob_acc.user_kp.public_key, GroupRole::Member};
    GroupMember gm_carol{carol_acc.user_fp, carol_acc.user_kp.public_key, GroupRole::Member};
    auto grp = alice_svc->createGroup("Tym Alfa", {gm_bob, gm_carol});
    REQUIRE(grp.ok());
    const ConversationId gid = grp.value().group_id;

    REQUIRE(alice_svc->sendText(gid, "Skupinova zprava pro vsechna zarizeni!").ok());
    PadId grp_pad{};
    grp_pad.fill(0x99);
    REQUIRE(alice_svc->commitScratchpadWord(gid, grp_pad, "Skupinovy pad", "Ukoly tymu ").ok());
    ReminderId grp_rem{};
    grp_rem.fill(0x88);
    REQUIRE(alice_svc->offerReminder(gid, 1860000100000ull, "Standup", 0, grp_rem, 1860000000000ull).ok());

    std::vector<uint8_t> grp_blob(100 * 1024);
    for (size_t i = 0; i < grp_blob.size(); ++i) grp_blob[i] = static_cast<uint8_t>((i * 17u + 3u) & 0xFFu);
    auto grp_att = alice_svc->importAndSendAttachment(gid, grp_blob, "application/octet-stream",
                                                      "plan_tymu.bin", "Skupinovy soubor");
    REQUIRE(grp_att.ok());
    const BlobId grp_blob_id = grp_att.value().blob.blob_id;

    REQUIRE(waitUntil([&]() {
        const auto p_b1 = bob1_svc->listScratchpads(gid);
        const auto p_b2 = bob2_svc->listScratchpads(gid);
        const auto p_c  = carol_svc->listScratchpads(gid);
        return p_b1.ok() && p_b1.value().size() == 1 &&
               p_b2.ok() && p_b2.value().size() == 1 &&
               p_c.ok()  && p_c.value().size() == 1 &&
               !bob1_svc->listReminders(gid).empty() &&
               !bob2_svc->listReminders(gid).empty() &&
               !carol_svc->listReminders(gid).empty() &&
               bob1_svc->hasBlob(grp_blob_id).value() &&
               bob2_svc->hasBlob(grp_blob_id).value() &&
               carol_svc->hasBlob(grp_blob_id).value();
    }, 10000));

    // Byte-for-byte kontrola desifrovaneho 100 KiB blobu na Bob-1, Bob-2 i Carol!
    for (ChatServiceV2* peer_svc : {bob1_svc.get(), bob2_svc.get(), carol_svc.get()}) {
        std::vector<uint8_t> read_out(grp_blob.size());
        auto n = peer_svc->readBlobAt(grp_blob_id, 0, read_out);
        REQUIRE(n.ok());
        CHECK(n.value() == grp_blob.size());
        CHECK(read_out == grp_blob);
    }

    // Deterministicke zastaveni vsech background vlaken.
    alice_adp->disconnect();
    bob1_adp->disconnect();
    bob2_adp->disconnect();
    carol_adp->disconnect();
    alice_adp.reset();
    bob1_adp.reset();
    bob2_adp.reset();
    carol_adp.reset();
    REQUIRE(alice_svc->close().ok());
    REQUIRE(bob1_svc->close().ok());
    REQUIRE(bob2_svc->close().ok());
    REQUIRE(carol_svc->close().ok());
}
