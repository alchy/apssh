// @component apchat-tests
// @purpose   Testy Faze B1: InboundDispatcher (Alice <-> Bob podepsane MessageFrameV2 text/reminder.1/call.1/scratchpad.1, Presence, Ack), REV-HIGH-05 autorizace skupin a ochrana proti Conversation Squatting, ContactDirectoryBridge, anti-HoL watermark a CallDatagramLink.
// @depends   core, crypto, ap_codec, ap_connection, apchat_transport_v2
// @thread    test
#include <apchat/v2/ithaca_transport.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/connection/session_connection.h>
#include <ithaca/crypto/hash.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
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
