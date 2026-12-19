// @component apchat-tests
// @purpose   Unit testy protokolu apchat v2: round-trip vsech ramcu, podepsana obalka, QoS P0..P4, limity 65519 B a nekanonicke CBOR.
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    test
#include <apchat/v2/frames.h>

#include <ithaca/ap/codec/cbor.h>
#include <ithaca/crypto/software_device_keys.h>

#include <doctest.h>

#include <algorithm>
#include <cstring>

using namespace apchat::v2;
using ithaca::ap::codec::CborValue;

namespace {

template <size_t N>
std::array<uint8_t, N> filled(uint8_t v) {
    std::array<uint8_t, N> a{};
    a.fill(v);
    return a;
}

}  // namespace

TEST_CASE("v2 frames: round-trip vsech typu ramcu") {
    auto keys_res = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys_res.ok());
    auto& keys = *keys_res.value();

    CborValue text_payload = CborValue::map();
    text_payload.set("text", CborValue::text("Ahoj svete v2!"));
    std::vector<uint8_t> raw_payload = ithaca::ap::codec::encodeCbor(text_payload);

    MessageFrameV2 msg;
    msg.conversation_id = filled<16>(0x11);
    msg.origin_device_id = filled<32>(0x22);
    msg.stream = filled<8>(0x33);
    msg.seq = 42;
    msg.sent_at_ms = 1734600000123ull;
    msg.kind = "text.1";
    msg.roster_ver = 3;
    msg.payload_cbor = raw_payload;
    REQUIRE(signEnvelope(msg, keys).ok());

    const std::vector<FrameV2> frames = {
        HelloFrameV2{{2}, filled<32>(0x01), {"blob.1", "call.1", "group.1", "presence.1", "scratchpad.1", "text.1"}},
        SyncFrameV2{filled<16>(0x02), ConversationKindV2::Group,
                    {StreamSeqV2{filled<32>(0x01), filled<8>(0x01), 10},
                     StreamSeqV2{filled<32>(0x02), filled<8>(0x01), 5}}, true},
        msg,
        AckFrameV2{filled<16>(0x11), filled<32>(0x22), filled<8>(0x33), 42, 42},
        ByeFrameV2{ByeReasonV2::Shutdown},
        BlobRequestFrameV2{filled<16>(0x11), filled<32>(0x44), 49152, 49152},
        BlobChunkFrameV2{filled<32>(0x44), 0, {1, 2, 3, 4, 5}, true},
        BlobCancelFrameV2{filled<32>(0x44), BlobCancelReasonV2::User},
        PresenceFrameV2{PresenceStateV2::Sleep, "Spim", 1734600000ull},
        TypingFrameV2{filled<16>(0x11), true},
        ReadFrameV2{filled<16>(0x11), filled<32>(0x22), filled<8>(0x33), 42, 1734600000500ull},
        CallInviteFrameV2{filled<16>(0x55), filled<16>(0x11), true, {"opus", "h264"}},
        CallAnswerFrameV2{filled<16>(0x55), true, "opus"},
        CallRejectFrameV2{filled<16>(0x55), CallRejectReasonV2::Busy},
        CallHangupFrameV2{filled<16>(0x55), CallHangupReasonV2::Normal},
        CallCandidatesFrameV2{filled<16>(0x55), {CallCandidateV2{"203.0.113.5", 45678, CandidateKindV2::Srflx}}},
        CallStatsFrameV2{filled<16>(0x55), 35, 12, 1200, true},
    };

    for (const FrameV2& f : frames) {
        auto enc = encodeFrameV2(f);
        REQUIRE(enc.ok());
        auto dec = decodeFrameV2(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == f);
    }
}

TEST_CASE("v2 frames: podpis obalky a selhani pri manipulaci 1 bajtu v payloadu") {
    auto keys_res = ithaca::crypto::SoftwareDeviceKeys::generate();
    REQUIRE(keys_res.ok());
    auto& keys = *keys_res.value();

    CborValue payload = CborValue::map();
    payload.set("text", CborValue::text("Tajna zprava 12345"));
    MessageFrameV2 msg;
    msg.conversation_id = filled<16>(0xAA);
    msg.origin_device_id = filled<32>(0xBB);
    msg.stream = filled<8>(0xCC);
    msg.seq = 1;
    msg.sent_at_ms = 1734600000000ull;
    msg.kind = "text.1";
    msg.roster_ver = 0;
    msg.payload_cbor = ithaca::ap::codec::encodeCbor(payload);

    REQUIRE(signEnvelope(msg, keys).ok());
    REQUIRE(verifyEnvelopeSignature(msg, keys.signingPublicKey()).ok());

    auto wire = encodeFrameV2(msg);
    REQUIRE(wire.ok());
    auto decoded = decodeFrameV2(wire.value());
    REQUIRE(decoded.ok());
    const auto& decoded_msg = std::get<MessageFrameV2>(decoded.value());
    CHECK(decoded_msg.payload_cbor == msg.payload_cbor);
    CHECK(verifyEnvelopeSignature(decoded_msg, keys.signingPublicKey()).ok());

    // Manipulace jedineho bajtu v payloadu na drate -> podpis musi selhat!
    std::vector<uint8_t> tampered = wire.value();
    const std::string needle = "12345";
    auto it = std::search(tampered.begin(), tampered.end(), needle.begin(), needle.end());
    REQUIRE(it != tampered.end());
    *it = '9';   // "12345" -> "92345"

    auto tampered_dec = decodeFrameV2(tampered);
    REQUIRE(tampered_dec.ok());
    const auto& tampered_msg = std::get<MessageFrameV2>(tampered_dec.value());
    CHECK(!verifyEnvelopeSignature(tampered_msg, keys.signingPublicKey()).ok());
}

TEST_CASE("v2 frames: ID konverzaci self a contact") {
    const UserFp alice = filled<32>(0x10);
    const UserFp bob = filled<32>(0x20);

    auto self_a = selfConversationIdV2(alice);
    auto self_b = selfConversationIdV2(bob);
    REQUIRE(self_a.ok());
    REQUIRE(self_b.ok());
    CHECK(self_a.value() != self_b.value());

    auto ab = contactConversationIdV2(alice, bob);
    auto ba = contactConversationIdV2(bob, alice);
    REQUIRE(ab.ok());
    REQUIRE(ba.ok());
    CHECK(ab.value() == ba.value());
    CHECK(ab.value() != self_a.value());

    // Stejny otisk dvakrat musi selhat.
    CHECK(!contactConversationIdV2(alice, alice).ok());
    // Spatna delka musi selhat.
    const std::array<uint8_t, 16> short_fp{};
    CHECK(!selfConversationIdV2(short_fp).ok());
}

TEST_CASE("v2 frames: QoS priority P0..P4") {
    CHECK(framePriority(ByeFrameV2{}) == QosPriority::P0);
    CHECK(framePriority(HelloFrameV2{}) == QosPriority::P0);
    CHECK(framePriority(CallInviteFrameV2{}) == QosPriority::P0);
    CHECK(framePriority(CallStatsFrameV2{}) == QosPriority::P0);

    CHECK(framePriority(AckFrameV2{}) == QosPriority::P1);
    CHECK(framePriority(SyncFrameV2{}) == QosPriority::P1);
    CHECK(framePriority(MessageFrameV2{}) == QosPriority::P1);

    CHECK(framePriority(PresenceFrameV2{PresenceStateV2::Sleep, "", 0}) == QosPriority::P2);
    CHECK(framePriority(TypingFrameV2{}) == QosPriority::P2);
    CHECK(framePriority(ReadFrameV2{}) == QosPriority::P2);

    CHECK(framePriority(BlobChunkFrameV2{}, false) == QosPriority::P3);
    CHECK(framePriority(BlobChunkFrameV2{}, true) == QosPriority::P4);
    CHECK(framePriority(BlobRequestFrameV2{}, true) == QosPriority::P4);
}

TEST_CASE("v2 frames: limity 65519 B, FrameReaderV2 a odmitnuti nekanonickeho CBOR") {
    // 1. Limit 65519 B v FrameReaderV2.
    FrameReaderV2 reader;
    // Delka 65520 (0xFFF0) je nad limitem 65519 (0xFFEF).
    const uint8_t too_big_hdr[2] = {0xFF, 0xF0};
    CHECK(!reader.feed(too_big_hdr).ok());

    // Delka 0 je take neplatna.
    FrameReaderV2 reader_zero;
    const uint8_t zero_hdr[2] = {0x00, 0x00};
    CHECK(!reader_zero.feed(zero_hdr).ok());

    // Platny ramec s rozdelenym privodem po 1 bajtu.
    auto enc = encodeFrameV2(ByeFrameV2{ByeReasonV2::Idle});
    REQUIRE(enc.ok());
    auto framed = withLengthV2(enc.value());
    REQUIRE(framed.ok());

    FrameReaderV2 stream_reader;
    for (size_t i = 0; i < framed.value().size(); ++i) {
        REQUIRE(stream_reader.feed(ByteView(framed.value().data() + i, 1)).ok());
    }
    auto body = stream_reader.next();
    REQUIRE(body.has_value());
    CHECK(*body == enc.value());

    // 2. BlobRequest s max_bytes > 49152 musi selhat.
    BlobRequestFrameV2 bad_req;
    bad_req.max_bytes = 49153;
    CHECK(!encodeFrameV2(bad_req).ok());

    // 3. Hello s neserazenymi nebo duplicitnimi capabilities musi selhat.
    HelloFrameV2 bad_hello{{2}, filled<32>(0x01), {"text.1", "blob.1"}};
    CHECK(!encodeFrameV2(bad_hello).ok());
    HelloFrameV2 dup_hello{{2}, filled<32>(0x01), {"text.1", "text.1"}};
    CHECK(!encodeFrameV2(dup_hello).ok());

    // 4. Nekanonicke CBOR: mapa s delsim zapisem delky (0xB8 0x02 misto 0xA2).
    const std::vector<uint8_t> non_canonical = {
        0xB8, 0x02,
        0x64, 't', 'y', 'p', 'e', 0x63, 'b', 'y', 'e',
        0x66, 'r', 'e', 'a', 's', 'o', 'n', 0x64, 'i', 'd', 'l', 'e',
    };
    CHECK(!decodeFrameV2(non_canonical).ok());

    // 5. Hloubka payload_cbor > kCborMaxDepth - 1 musi byt odmitnuta uz pri encodeFrameV2.
    CborValue deep = CborValue::unsignedInteger(1);
    for (int i = 0; i < ithaca::ap::codec::kCborMaxDepth; ++i) {
        CborValue m = CborValue::map();
        m.set("a", std::move(deep));
        deep = std::move(m);
    }
    MessageFrameV2 deep_msg;
    deep_msg.seq = 1;
    deep_msg.kind = "text.1";
    deep_msg.payload_cbor = ithaca::ap::codec::encodeCbor(deep);
    CHECK(!encodeFrameV2(deep_msg).ok());

    // 6. FrameReaderV2 strop kMaxReaderBufferBytes proti nafukovani bufferu bez volani next().
    FrameReaderV2 cap_reader;
    const std::vector<uint8_t> valid_chunk(kMaxFrameBytesV2, 0x00);
    auto framed_big = withLengthV2(valid_chunk);
    REQUIRE(framed_big.ok());
    // 4 cele ramce (4 * 65521 > 4 * 65519) bez vyzvednuti next() musi prekrocit strop.
    REQUIRE(cap_reader.feed(framed_big.value()).ok());
    REQUIRE(cap_reader.feed(framed_big.value()).ok());
    REQUIRE(cap_reader.feed(framed_big.value()).ok());
    CHECK(!cap_reader.feed(framed_big.value()).ok());
}
