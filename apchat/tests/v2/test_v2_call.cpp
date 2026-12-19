// @component apchat-tests
// @purpose   Unit testy CallModule (call.1): stavovy automat, CBOR, zive prepnuti VoiceOpus <-> MusicPcm48k, EWMA hystereze, PCM pass-through a NAL fragmentace + PLI.
// @depends   core, crypto, ap_codec, apchat_modules
// @thread    test
#include <apchat/v2/call.h>

#include <doctest.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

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

CallId callId(uint8_t v) {
    CallId id{};
    id.fill(v);
    return id;
}

MediaSalt mediaSalt(uint8_t v) {
    MediaSalt s{};
    for (size_t i = 0; i < s.size(); ++i) {
        s[i] = static_cast<uint8_t>(v + i);
    }
    return s;
}

bool isAllZeroBytes(ByteView bytes) {
    for (uint8_t b : bytes) {
        if (b != 0) return false;
    }
    return true;
}

struct MockPlatformCallPort final : PlatformCallPort {
    int          incoming_count  = 0;
    int          outgoing_count  = 0;
    int          connected_count = 0;
    int          mode_count      = 0;
    int          ended_count     = 0;
    AudioProfile last_profile    = AudioProfile::VoiceOpus;
    bool         last_video      = false;
    std::string  last_end_reason;

    void onIncomingCall(const CallId&, const ConversationId&, AudioProfile profile, bool video_enabled) override {
        ++incoming_count;
        last_profile = profile;
        last_video   = video_enabled;
    }
    void onOutgoingCallStarted(const CallId&, const ConversationId&) override { ++outgoing_count; }
    void onCallConnected(const CallId&) override { ++connected_count; }
    void onCallModeChanged(const CallId&, AudioProfile profile, bool video_enabled) override {
        ++mode_count;
        last_profile = profile;
        last_video   = video_enabled;
    }
    void onCallEnded(const CallId&, std::string_view reason) override {
        ++ended_count;
        last_end_reason = std::string(reason);
    }
};

struct MockVideoCodecPort final : VideoCodecPort {
    int keyframe_requests = 0;

    Status configure(VideoResolution, uint32_t, uint8_t) override { return okStatus(); }
    Result<std::vector<uint8_t>> encodeFrame(const VideoFrame& raw) override { return raw.data; }
    Result<VideoFrame> decodeNal(ByteView nal) override {
        VideoFrame f;
        f.data.assign(nal.begin(), nal.end());
        return f;
    }
    void requestKeyframe() override { ++keyframe_requests; }
};

}  // namespace

TEST_CASE("call: CBOR round-trip a validace vsech signalizacnich ramcu call.1") {
    // Offer
    {
        CallSignalPayload p;
        p.type                   = CallSignalType::Offer;
        p.call_id                = callId(0x11);
        p.audio_profile          = AudioProfile::MusicPcm48k;
        p.video_enabled          = false;
        p.relay_fallback_allowed = true;
        p.media_salt             = mediaSalt(0x20);
        auto enc                 = encodeCallSignalPayload(p);
        REQUIRE(enc.ok());
        auto dec = decodeCallSignalPayload(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == p);
    }

    // Answer
    {
        CallSignalPayload p;
        p.type          = CallSignalType::Answer;
        p.call_id       = callId(0x11);
        p.audio_profile = AudioProfile::VoiceOpus;
        p.video_enabled = true;
        p.media_salt    = mediaSalt(0x40);
        auto enc        = encodeCallSignalPayload(p);
        REQUIRE(enc.ok());
        auto dec = decodeCallSignalPayload(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == p);
    }

    // ModeChange
    {
        CallSignalPayload p;
        p.type          = CallSignalType::ModeChange;
        p.call_id       = callId(0x11);
        p.audio_profile = AudioProfile::MusicPcm48k;
        p.video_enabled = false;
        auto enc        = encodeCallSignalPayload(p);
        REQUIRE(enc.ok());
        auto dec = decodeCallSignalPayload(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == p);
    }

    // ProbeAck
    {
        CallSignalPayload p;
        p.type           = CallSignalType::ProbeAck;
        p.call_id        = callId(0x11);
        p.rtt_ms         = 24;
        p.loss_pct_x100  = 150;   // 1.50 %
        p.estimated_kbps = 1200;
        p.probe_seq      = 42;
        p.timestamp_ms   = 1766000001000ull;
        auto enc         = encodeCallSignalPayload(p);
        REQUIRE(enc.ok());
        auto dec = decodeCallSignalPayload(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == p);
    }

    // Hangup / Decline / Busy
    for (auto t : {CallSignalType::Hangup, CallSignalType::Decline, CallSignalType::Busy}) {
        CallSignalPayload p;
        p.type    = t;
        p.call_id = callId(0x33);
        p.reason  = "normal";
        auto enc  = encodeCallSignalPayload(p);
        REQUIRE(enc.ok());
        auto dec = decodeCallSignalPayload(enc.value());
        REQUIRE(dec.ok());
        CHECK(dec.value() == p);
    }

    // Neplatne hodnoty musi byt odmitnuty.
    CallSignalPayload zero_id;
    zero_id.type       = CallSignalType::Offer;
    zero_id.media_salt = mediaSalt(1);
    CHECK(!encodeCallSignalPayload(zero_id).ok());

    CallSignalPayload zero_salt;
    zero_salt.type    = CallSignalType::Offer;
    zero_salt.call_id = callId(1);
    CHECK(!encodeCallSignalPayload(zero_salt).ok());

    CallSignalPayload bad_loss;
    bad_loss.type          = CallSignalType::ProbeAck;
    bad_loss.call_id       = callId(1);
    bad_loss.loss_pct_x100 = 10001;
    CHECK(!encodeCallSignalPayload(bad_loss).ok());
}

TEST_CASE("call: stavovy automat, 0-RTT klice, zive prepnuti VoiceOpus <-> MusicPcm48k a nulovani tajemstvi") {
    MockPlatformCallPort alice_plat;
    MockPlatformCallPort bob_plat;
    CallEngine           alice(&alice_plat);
    CallEngine           bob(&bob_plat);

    const auto cid       = convId(0x01);
    const auto call_id   = callId(0xAA);
    const auto alice_fp  = userFp(0x10);
    const auto bob_fp    = userFp(0x20);
    const auto salt_a    = mediaSalt(0x30);
    const auto salt_b    = mediaSalt(0x70);

    CHECK(alice.state() == CallState::Idle);
    CHECK(bob.state() == CallState::Idle);

    // 1. Alice zahaji hovor (VoiceOpus + video).
    auto offer = alice.startOutgoingCall(cid, call_id, AudioProfile::VoiceOpus, true, true, salt_a, 1000);
    REQUIRE(offer.ok());
    CHECK(alice.state() == CallState::OutgoingRinging);
    CHECK(alice_plat.outgoing_count == 1);

    // 2. Bob prijme Offer -> IncomingRinging.
    REQUIRE(bob.onRemoteSignal(cid, alice_fp, offer.value(), 1050).ok());
    CHECK(bob.state() == CallState::IncomingRinging);
    CHECK(bob_plat.incoming_count == 1);

    // 3. Bob prijme hovor -> Connecting + odvozeni 0-RTT klicu.
    auto answer = bob.acceptIncomingCall(call_id, AudioProfile::VoiceOpus, true, salt_b, 1100);
    REQUIRE(answer.ok());
    CHECK(bob.state() == CallState::Connecting);
    CHECK(bob.hasMediaKeys());

    // 4. Alice zpracuje Answer -> Connecting + symetricke 0-RTT klice!
    REQUIRE(alice.onRemoteSignal(cid, bob_fp, answer.value(), 1150).ok());
    CHECK(alice.state() == CallState::Connecting);
    CHECK(alice.hasMediaKeys());

    CHECK(std::equal(alice.mediaKeyTx().begin(), alice.mediaKeyTx().end(),
                     bob.mediaKeyRx().begin(), bob.mediaKeyRx().end()));
    CHECK(std::equal(alice.mediaKeyRx().begin(), alice.mediaKeyRx().end(),
                     bob.mediaKeyTx().begin(), bob.mediaKeyTx().end()));
    CHECK(!std::equal(alice.mediaKeyTx().begin(), alice.mediaKeyTx().end(),
                      alice.mediaKeyRx().begin(), alice.mediaKeyRx().end()));

    // 5. Obe strany prejdou do Active.
    REQUIRE(alice.markConnected(call_id, 1200).ok());
    REQUIRE(bob.markConnected(call_id, 1200).ok());
    CHECK(alice.state() == CallState::Active);
    CHECK(bob.state() == CallState::Active);
    CHECK(alice_plat.connected_count == 1);
    CHECK(bob_plat.connected_count == 1);

    // 6. Zive prepnuti za behu hovoru: VoiceOpus -> MusicPcm48k (hra na piano, video vypnuto).
    auto to_music = alice.changeMode(call_id, AudioProfile::MusicPcm48k, false, 2000, 2);
    REQUIRE(to_music.ok());
    CHECK(alice.activeAudioProfile() == AudioProfile::MusicPcm48k);
    CHECK(!alice.videoEnabled());

    REQUIRE(bob.onRemoteSignal(cid, alice_fp, to_music.value(), 2020).ok());
    CHECK(bob.activeAudioProfile() == AudioProfile::MusicPcm48k);
    CHECK(!bob.videoEnabled());
    CHECK(bob_plat.mode_count == 1);
    CHECK(bob_plat.last_profile == AudioProfile::MusicPcm48k);

    // A zive prepnuti zpet: MusicPcm48k -> VoiceOpus + video.
    auto to_voice = bob.changeMode(call_id, AudioProfile::VoiceOpus, true, 3000);
    REQUIRE(to_voice.ok());
    REQUIRE(alice.onRemoteSignal(cid, bob_fp, to_voice.value(), 3020).ok());
    CHECK(alice.activeAudioProfile() == AudioProfile::VoiceOpus);
    CHECK(alice.videoEnabled());

    // 7. Ukonceni hovoru -> Ended a nulovani media_salt + odvozenych klicu.
    auto bye = alice.hangup(call_id, "normal", 4000);
    REQUIRE(bye.ok());
    CHECK(alice.state() == CallState::Ended);
    CHECK(!alice.hasMediaKeys());
    CHECK(isAllZeroBytes(alice.localSaltForTest()));
    CHECK(isAllZeroBytes(alice.remoteSaltForTest()));

    REQUIRE(bob.onRemoteSignal(cid, alice_fp, bye.value(), 4050).ok());
    CHECK(bob.state() == CallState::Ended);
    CHECK(!bob.hasMediaKeys());
    CHECK(isAllZeroBytes(bob.localSaltForTest()));
    CHECK(isAllZeroBytes(bob.remoteSaltForTest()));
    CHECK(bob_plat.ended_count == 1);
    CHECK(bob_plat.last_end_reason == "normal");

    REQUIRE(alice.resetToIdle().ok());
    CHECK(alice.state() == CallState::Idle);
}

TEST_CASE("call: ochrana proti neplatnym prechodum a cizimu call_id") {
    CallEngine engine;
    const auto cid        = convId(2);
    const auto other_cid  = convId(3);
    const auto cid_call   = callId(0x55);
    const auto foreign_id = callId(0x99);
    const auto peer_fp    = userFp(0x33);

    // Answer v Idle musi selhat.
    CallSignalPayload stray_answer;
    stray_answer.type       = CallSignalType::Answer;
    stray_answer.call_id    = cid_call;
    stray_answer.media_salt = mediaSalt(1);
    CHECK(!engine.onRemoteSignal(cid, peer_fp, stray_answer, 1000).ok());

    // ModeChange v Idle musi selhat.
    CHECK(!engine.changeMode(cid_call, AudioProfile::MusicPcm48k, false, 1000).ok());

    // Zahajeni odchoziho hovoru.
    auto offer = engine.startOutgoingCall(cid, cid_call, AudioProfile::VoiceOpus, false, true, mediaSalt(2), 1000);
    REQUIRE(offer.ok());

    // Dalsi prichozi Offer behem zvoneni -> Busy.
    CallSignalPayload second_offer;
    second_offer.type       = CallSignalType::Offer;
    second_offer.call_id    = foreign_id;
    second_offer.media_salt = mediaSalt(3);
    auto busy_st            = engine.onRemoteSignal(other_cid, peer_fp, second_offer, 1050);
    CHECK(!busy_st.ok());
    CHECK(busy_st.code == ErrorCode::Busy);

    // Answer s cizim call_id -> VerificationFailed.
    CallSignalPayload foreign_answer;
    foreign_answer.type       = CallSignalType::Answer;
    foreign_answer.call_id    = foreign_id;
    foreign_answer.media_salt = mediaSalt(4);
    auto bad_id               = engine.onRemoteSignal(cid, peer_fp, foreign_answer, 1100);
    CHECK(!bad_id.ok());
    CHECK(bad_id.code == ErrorCode::VerificationFailed);

    // Answer ze spatne konverzace -> VerificationFailed.
    CallSignalPayload wrong_conv_answer = foreign_answer;
    wrong_conv_answer.call_id           = cid_call;
    auto bad_conv                       = engine.onRemoteSignal(other_cid, peer_fp, wrong_conv_answer, 1100);
    CHECK(!bad_conv.ok());
    CHECK(bad_conv.code == ErrorCode::VerificationFailed);

    // markConnected z OutgoingRinging musi selhat.
    CHECK(!engine.markConnected(cid_call, 1150).ok());

    // Hangup s cizim call_id -> VerificationFailed.
    auto bad_hangup = engine.hangup(foreign_id, "normal", 1200);
    CHECK(!bad_hangup.ok());
    CHECK(bad_hangup.error().code == ErrorCode::VerificationFailed);
    CHECK(engine.state() == CallState::OutgoingRinging);
}

TEST_CASE("call: EWMA BandwidthEstimator s hysterezi (upgrade po 3 s, okamzity downgrade, hudebni priorita)") {
    BandwidthEstimator est;
    est.setVideoRequested(true);

    // 1. Pocatecni stav < 250 kbps -> VoiceOpus bez videa.
    auto d0 = est.onSample({.throughput_kbps = 200, .rtt_ms = 40, .loss_pct = 0.0, .timestamp_ms = 0});
    CHECK(d0.audio_profile == AudioProfile::VoiceOpus);
    CHECK(d0.video_resolution == VideoResolution::Off);

    // 2. Nadbytek pasma (600 kbps) - nesmi upgradovat ihned, az po 3 s stability!
    auto d1 = est.onSample({.throughput_kbps = 600, .rtt_ms = 35, .loss_pct = 0.0, .timestamp_ms = 1000});
    CHECK(d1.video_resolution == VideoResolution::Off);
    auto d2 = est.onSample({.throughput_kbps = 600, .rtt_ms = 35, .loss_pct = 0.0, .timestamp_ms = 2500});
    CHECK(d2.video_resolution == VideoResolution::Off);
    auto d3 = est.onSample({.throughput_kbps = 600, .rtt_ms = 35, .loss_pct = 0.0, .timestamp_ms = 4000});
    CHECK(d3.video_resolution == VideoResolution::Video360p);

    // 3. Vysoke pasmo (>= 900 kbps) -> upgrade na Video720p po 3 s stability.
    for (uint64_t t = 5000; t <= 12000; t += 1000) {
        (void)est.onSample({.throughput_kbps = 1400, .rtt_ms = 25, .loss_pct = 0.0, .timestamp_ms = t});
    }
    CHECK(est.currentDecision().video_resolution == VideoResolution::Video720p);

    // 4. Ztratovost > 5 % -> OKAMZITY downgrade bez cekani!
    auto d_loss = est.onSample({.throughput_kbps = 1400, .rtt_ms = 60, .loss_pct = 7.5, .timestamp_ms = 12500});
    CHECK(d_loss.video_resolution == VideoResolution::Video360p);

    // 5. Hudebni rezim mono (>= 850 kbps): audio ma absolutni prioritu pred videem!
    // Nejdriv ustalime nizkou ztratovost a pasmo 700 kbps (< 850 kbps).
    est.reset();
    est.setVideoRequested(true);
    est.setMusicMode(true, 1);
    auto dm_low = est.onSample({.throughput_kbps = 700, .rtt_ms = 20, .loss_pct = 0.0, .timestamp_ms = 0});
    CHECK(dm_low.audio_profile == AudioProfile::MusicOpusHq);
    CHECK(dm_low.video_resolution == VideoResolution::Off);
    CHECK(dm_low.music_fallback_notice);
    CHECK(!dm_low.notice.empty());

    // Zvyseni pasma >= 850 kbps mono -> upgrade na MusicPcm48k po 3 s stability.
    for (uint64_t t = 1000; t <= 8000; t += 1000) {
        (void)est.onSample({.throughput_kbps = 1100, .rtt_ms = 18, .loss_pct = 0.0, .timestamp_ms = t});
    }
    auto dm_hi = est.currentDecision();
    CHECK(dm_hi.audio_profile == AudioProfile::MusicPcm48k);
    CHECK(dm_hi.video_resolution == VideoResolution::Off);
    CHECK(!dm_hi.music_fallback_notice);

    // Stereo hudebni rezim vyzaduje >= 1650 kbps -> pri 1100 kbps okamzity fallback na MusicOpusHq s upozornenim.
    est.setMusicMode(true, 2);
    auto dm_stereo_low = est.currentDecision();
    CHECK(dm_stereo_low.audio_profile == AudioProfile::MusicOpusHq);
    CHECK(dm_stereo_low.music_fallback_notice);

    for (uint64_t t = 9000; t <= 18000; t += 1000) {
        (void)est.onSample({.throughput_kbps = 2000, .rtt_ms = 15, .loss_pct = 0.0, .timestamp_ms = t});
    }
    auto dm_stereo_hi = est.currentDecision();
    CHECK(dm_stereo_hi.audio_profile == AudioProfile::MusicPcm48k);
    CHECK(!dm_stereo_hi.music_fallback_notice);
}

TEST_CASE("call: PcmPassThroughCodec 48 kHz 16-bit PCM bez ztraty vzorku a limit 1160 B") {
    // Stereo 5 ms @ 48 kHz = 240 * 2 = 480 vzorku = 960 B (<= 1160 B bez fragmentace).
    PcmPassThroughCodec codec(2);
    CHECK(codec.profile() == AudioProfile::MusicPcm48k);
    CHECK(codec.sampleRateHz() == 48000);
    CHECK(codec.channels() == 2);
    CHECK(codec.frameDurationMs() == 5);
    CHECK(codec.expectedSamplesPerFrame() == 480);

    std::vector<int16_t> samples(480);
    for (size_t i = 0; i < samples.size(); ++i) {
        if (i == 0) samples[i] = -32768;
        else if (i == 1) samples[i] = 32767;
        else if (i == 2) samples[i] = 0;
        else samples[i] = static_cast<int16_t>((static_cast<int>(i) * 137) - 30000);
    }

    auto encoded = codec.encode(samples);
    REQUIRE(encoded.ok());
    CHECK(encoded.value().size() == 960);
    CHECK(encoded.value().size() <= kMaxMediaDatagramBytes);

    auto decoded = codec.decode(encoded.value());
    REQUIRE(decoded.ok());
    CHECK(decoded.value() == samples);

    // Lichy pocet vzorku pro stereo musi selhat.
    std::vector<int16_t> bad_odd(479, 0);
    CHECK(!codec.encode(bad_odd).ok());

    // 10 ms stereo (960 vzorku = 1920 B > 1160 B) musi byt odmitnuto.
    AudioProfileSpec too_big = audioProfileSpec(AudioProfile::MusicPcm48k, 2);
    too_big.frame_duration_ms = 10;
    CHECK(!codec.configure(too_big).ok());
    std::vector<int16_t> too_many(600, 0);
    CHECK(!codec.encode(too_many).ok());

    // Spatny profil v configure musi selhat.
    CHECK(!codec.configure(audioProfileSpec(AudioProfile::VoiceOpus)).ok());
}

TEST_CASE("call: video NAL fragmentace <= 1160 B, reassembly a PLI pri ztrate paketu") {
    MockVideoCodecPort mock_codec;
    NalReassembler     reassembler(&mock_codec);

    // 1. Velka NAL jednotka (5000 B) -> musi se rozpadnout na datagramy <= 1160 B a bezchybne slozit.
    std::vector<uint8_t> nal1(5000);
    for (size_t i = 0; i < nal1.size(); ++i) {
        nal1[i] = static_cast<uint8_t>((i * 31u + 7u) & 0xFFu);
    }

    auto frags1 = NalPacketizer::fragment(1, nal1, true);
    REQUIRE(frags1.ok());
    REQUIRE(frags1.value().size() == 5);
    for (const auto& pkt : frags1.value()) {
        CHECK(pkt.size() <= kMaxMediaDatagramBytes);
    }

    // Doruceni mimo poradi (fragment 2, 0, 4, 1, 3) musi slozit totoznou NAL jednotku bez PLI.
    const size_t order[] = {2, 0, 4, 1, 3};
    std::optional<std::vector<uint8_t>> assembled1;
    for (size_t idx : order) {
        auto r = reassembler.onDatagram(frags1.value()[idx]);
        REQUIRE(r.ok());
        CHECK(!r.value().packet_loss_detected);
        if (r.value().complete_nal) {
            assembled1 = r.value().complete_nal;
            CHECK(r.value().keyframe);
            CHECK(r.value().frame_id == 1);
        }
    }
    REQUIRE(assembled1.has_value());
    CHECK(*assembled1 == nal1);
    CHECK(mock_codec.keyframe_requests == 0);
    CHECK(reassembler.pliCount() == 0);

    // 2. Ztrata fragmentu u snimku 2 -> prichod snimku 3 musi detekovat ztratu a zavolat requestKeyframe() (PLI).
    std::vector<uint8_t> nal2(2500, 0xAB);
    auto                 frags2 = NalPacketizer::fragment(2, nal2, false);
    REQUIRE(frags2.ok());
    REQUIRE(frags2.value().size() == 3);

    // Dorucime jen fragment 0 ze snimku 2 (fragmenty 1 a 2 se ztrati).
    auto r2_0 = reassembler.onDatagram(frags2.value()[0]);
    REQUIRE(r2_0.ok());
    CHECK(!r2_0.value().complete_nal.has_value());
    CHECK(mock_codec.keyframe_requests == 0);

    // Dorazi snimek 3 (maly keyframe v 1 fragmentu) -> detekce ztraty snimku 2 -> PLI!
    std::vector<uint8_t> nal3(400, 0xCD);
    auto                 frags3 = NalPacketizer::fragment(3, nal3, true);
    REQUIRE(frags3.ok());
    REQUIRE(frags3.value().size() == 1);

    auto r3 = reassembler.onDatagram(frags3.value()[0]);
    REQUIRE(r3.ok());
    CHECK(r3.value().packet_loss_detected);
    CHECK(r3.value().pli_requested);
    CHECK(mock_codec.keyframe_requests == 1);
    CHECK(reassembler.pliCount() == 1);
    REQUIRE(r3.value().complete_nal.has_value());
    CHECK(*r3.value().complete_nal == nal3);
}

TEST_CASE("call: H-1 overeni sender_user_fp, M-3 glare tie-breaker, ProbeAck monotonicita a L-1 shodne media_salt") {
    const auto cid      = convId(0x44);
    const auto alice_fp = userFp(0x11);
    const auto bob_fp   = userFp(0x22);
    const auto eve_fp   = userFp(0x99);
    const auto zero_fp  = UserFp{};

    // 1. All-zero sender_user_fp musi byt odmitnut.
    CallEngine alice;
    CallSignalPayload offer_sig;
    offer_sig.type       = CallSignalType::Offer;
    offer_sig.call_id    = callId(0x10);
    offer_sig.media_salt = mediaSalt(0x10);
    auto zero_st         = alice.onRemoteSignal(cid, zero_fp, offer_sig, 1000);
    CHECK(!zero_st.ok());
    CHECK(zero_st.code == ErrorCode::InvalidArgument);

    // 2. expected_peer_fp brani podvrzene odpovedi od ciziho ucastnika (Eve).
    auto out_offer = alice.startOutgoingCall(cid, callId(0x10), AudioProfile::VoiceOpus, false, true,
                                             mediaSalt(0x20), 1000, 1, bob_fp);
    REQUIRE(out_offer.ok());

    CallSignalPayload spoofed_answer;
    spoofed_answer.type       = CallSignalType::Answer;
    spoofed_answer.call_id    = callId(0x10);
    spoofed_answer.media_salt = mediaSalt(0x30);
    auto eve_ans              = alice.onRemoteSignal(cid, eve_fp, spoofed_answer, 1050);
    CHECK(!eve_ans.ok());
    CHECK(eve_ans.code == ErrorCode::VerificationFailed);
    CHECK(alice.state() == CallState::OutgoingRinging);

    // Bob odpovi se stejnym media_salt jako Alice -> L-1 musi odmitnout a ukoncit hovor!
    CallSignalPayload same_salt_ans = spoofed_answer;
    same_salt_ans.media_salt        = mediaSalt(0x20);
    auto same_salt_st               = alice.onRemoteSignal(cid, bob_fp, same_salt_ans, 1060);
    CHECK(!same_salt_st.ok());
    CHECK(same_salt_st.code == ErrorCode::VerificationFailed);
    CHECK(alice.state() == CallState::Ended);

    // 3. Aktivni hovor: cizi sender_user_fp (Eve) se spravnym (conv_id, call_id) nesmi shodit hovor ani zmenit profil!
    REQUIRE(alice.resetToIdle().ok());
    out_offer = alice.startOutgoingCall(cid, callId(0x20), AudioProfile::VoiceOpus, false, true,
                                        mediaSalt(0x21), 2000, 1, bob_fp);
    REQUIRE(out_offer.ok());
    CallSignalPayload bob_ans;
    bob_ans.type       = CallSignalType::Answer;
    bob_ans.call_id    = callId(0x20);
    bob_ans.media_salt = mediaSalt(0x41);
    REQUIRE(alice.onRemoteSignal(cid, bob_fp, bob_ans, 2050).ok());
    REQUIRE(alice.markConnected(callId(0x20), 2100).ok());

    CallSignalPayload eve_mode;
    eve_mode.type          = CallSignalType::ModeChange;
    eve_mode.call_id       = callId(0x20);
    eve_mode.audio_profile = AudioProfile::MusicPcm48k;
    CHECK(alice.onRemoteSignal(cid, eve_fp, eve_mode, 2200).code == ErrorCode::VerificationFailed);
    CHECK(alice.activeAudioProfile() == AudioProfile::VoiceOpus);

    CallSignalPayload eve_hangup;
    eve_hangup.type    = CallSignalType::Hangup;
    eve_hangup.call_id = callId(0x20);
    eve_hangup.reason  = "spoof";
    CHECK(alice.onRemoteSignal(cid, eve_fp, eve_hangup, 2250).code == ErrorCode::VerificationFailed);
    CHECK(alice.state() == CallState::Active);

    // 4. ProbeAck: striktni monotonicita probe_seq (M-3).
    CallSignalPayload probe1;
    probe1.type           = CallSignalType::ProbeAck;
    probe1.call_id        = callId(0x20);
    probe1.rtt_ms         = 20;
    probe1.estimated_kbps = 1000;
    probe1.probe_seq      = 5;
    probe1.timestamp_ms   = 2300;
    REQUIRE(alice.onRemoteSignal(cid, bob_fp, probe1, 2300).ok());
    CHECK(!alice.onRemoteSignal(cid, bob_fp, probe1, 2350).ok());  // duplicitni seq
    probe1.probe_seq = 4;
    CHECK(!alice.onRemoteSignal(cid, bob_fp, probe1, 2400).ok());  // starsi seq

    // 5. Glare tie-breaker (M-3): vyssi call_id vyhrava jako iniciator.
    CallEngine g_low;
    CallEngine g_high;
    REQUIRE(g_low.startOutgoingCall(cid, callId(0x10), AudioProfile::VoiceOpus, false, true,
                                    mediaSalt(0x51), 3000, 1, bob_fp).ok());
    REQUIRE(g_high.startOutgoingCall(cid, callId(0x80), AudioProfile::VoiceOpus, false, true,
                                     mediaSalt(0x52), 3000, 1, alice_fp).ok());

    CallSignalPayload high_offer;
    high_offer.type       = CallSignalType::Offer;
    high_offer.call_id    = callId(0x80);
    high_offer.media_salt = mediaSalt(0x52);
    // g_low ma nizsi call_id (0x10 < 0x80) -> ustoupi a prejde na IncomingRinging pro 0x80!
    REQUIRE(g_low.onRemoteSignal(cid, bob_fp, high_offer, 3010).ok());
    CHECK(g_low.state() == CallState::IncomingRinging);
    CHECK(g_low.activeCallId() == callId(0x80));

    CallSignalPayload low_offer;
    low_offer.type       = CallSignalType::Offer;
    low_offer.call_id    = callId(0x10);
    low_offer.media_salt = mediaSalt(0x51);
    // g_high ma vyssi call_id (0x80 > 0x10) -> zustane OutgoingRinging a vrati Busy!
    CHECK(g_high.onRemoteSignal(cid, alice_fp, low_offer, 3010).code == ErrorCode::Busy);
    CHECK(g_high.state() == CallState::OutgoingRinging);
    CHECK(g_high.activeCallId() == callId(0x80));
}

TEST_CASE("call: M-1 NaN/Inf v BandwidthEstimator, M-2/L-4 NAL wraparound a flagy, L-5 enum bounds") {
    // M-1: NaN/Inf ztratovost -> fail-safe okamzity downgrade (100 % loss).
    BandwidthEstimator est({.ewma_alpha = std::numeric_limits<double>::quiet_NaN(),
                            .upgrade_hold_ms = 3000,
                            .loss_downgrade_threshold = std::numeric_limits<double>::infinity()});
    est.setVideoRequested(true);
    for (uint64_t t = 0; t <= 4000; t += 1000) {
        (void)est.onSample({.throughput_kbps = 600, .rtt_ms = 20, .loss_pct = 0.0, .timestamp_ms = t});
    }
    REQUIRE(est.currentDecision().video_resolution == VideoResolution::Video360p);
    auto d_nan = est.onSample({.throughput_kbps = 600,
                               .rtt_ms          = 20,
                               .loss_pct        = std::numeric_limits<double>::quiet_NaN(),
                               .timestamp_ms    = 4500});
    CHECK(d_nan.video_resolution == VideoResolution::Off);

    // M-2: uint32_t serial-number wraparound v NalReassembler (0xFFFFFFFF -> 0x00000000 bez falesneho PLI).
    NalReassembler re;
    std::vector<uint8_t> small_nal(100, 0x77);
    for (uint32_t fid : {0xFFFFFFFEu, 0xFFFFFFFFu, 0x00000000u, 0x00000001u}) {
        auto frags = NalPacketizer::fragment(fid, small_nal, true);
        REQUIRE(frags.ok());
        auto res = re.onDatagram(frags.value()[0]);
        REQUIRE(res.ok());
        CHECK(!res.value().packet_loss_detected);
        REQUIRE(res.value().complete_nal.has_value());
        CHECK(*res.value().complete_nal == small_nal);
    }
    CHECK(re.pliCount() == 0);

    // L-4: Rezervovany bit ve flags a nekonzistentni end/keyframe flagy musi byt odmitnuty.
    auto bad_frags = NalPacketizer::fragment(2, std::vector<uint8_t>(2000, 0x55), true);
    REQUIRE(bad_frags.ok());
    REQUIRE(bad_frags.value().size() == 2);
    auto bad_reserved = bad_frags.value()[0];
    bad_reserved[8] |= 0x80u;  // rezervovany bit
    CHECK(!re.onDatagram(bad_reserved).ok());

    auto bad_end = bad_frags.value()[0];
    bad_end[8] |= 0x02u;  // kNalFlagEnd na prvnim ze 2 fragmentu
    CHECK(!re.onDatagram(bad_end).ok());

    // Nekonzistentni keyframe flag v druhem fragmentu tehoz snimku.
    REQUIRE(re.onDatagram(bad_frags.value()[0]).ok());
    auto bad_kf = bad_frags.value()[1];
    bad_kf[8] &= static_cast<uint8_t>(~0x01u);  // odstran kNalFlagKeyframe
    CHECK(!re.onDatagram(bad_kf).ok());

    // L-5: Bounds-check *Name(enum) s fallbackem "unknown".
    CHECK(std::string_view(callStateName(static_cast<CallState>(255))) == "unknown");
    CHECK(std::string_view(audioProfileName(static_cast<AudioProfile>(255))) == "unknown");
    CHECK(std::string_view(videoResolutionName(static_cast<VideoResolution>(255))) == "unknown");
    CHECK(std::string_view(callSignalTypeName(static_cast<CallSignalType>(255))) == "unknown");
}
