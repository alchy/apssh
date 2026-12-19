// @component apchat_modules
// @purpose   Implementace CallModule (call.1): stavovy automat, CBOR kodek, PCM pass-through, EWMA hystereze a NAL fragmentace/reassembly.
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    any
#include <apchat/v2/call.h>

#include <ithaca/ap/codec/text.h>
#include <ithaca/crypto/hash.h>

#include <algorithm>
#include <cmath>
#include <cstring>

namespace apchat::v2 {
namespace {

constexpr const char* kCallStateNames[] = {
    "idle", "outgoing_ringing", "incoming_ringing", "connecting", "active", "ended"
};

constexpr const char* kAudioProfileNames[] = {
    "voice_opus", "music_opus_hq", "music_pcm_48k"
};

constexpr const char* kVideoResolutionNames[] = {
    "off", "360p", "720p"
};

constexpr const char* kCallSignalTypeNames[] = {
    "offer", "answer", "mode_change", "probe_ack", "hangup", "decline", "busy"
};

constexpr uint8_t kNalFlagKeyframe = 0x01u;
constexpr uint8_t kNalFlagEnd      = 0x02u;

bool isAllZero(ByteView bytes) noexcept {
    for (uint8_t b : bytes) {
        if (b != 0) return false;
    }
    return true;
}

void writeBe16(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<uint8_t>(v & 0xFFu);
}

void writeBe32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<uint8_t>(v & 0xFFu);
}

uint16_t readBe16(const uint8_t* src) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8) | src[1]);
}

uint32_t readBe32(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

// RFC 1982 serial-number porovnani pro uint32_t frame_id (wraparound-safe).
int32_t frameSeqDiff(uint32_t a, uint32_t b) noexcept {
    return static_cast<int32_t>(a - b);
}

Status validateReason(std::string_view reason) {
    if (reason.size() > kMaxCallReasonBytes) {
        return makeError(ErrorCode::InvalidArgument, "call: reason too long");
    }
    if (!reason.empty() && (!codec::isValidUtf8(reason) || !isAllowedTextV2(reason, true))) {
        return makeError(ErrorCode::InvalidArgument, "call: invalid reason text");
    }
    return okStatus();
}

Status validateCallSignalPayload(const CallSignalPayload& p) {
    if (isAllZero(p.call_id)) {
        return makeError(ErrorCode::InvalidArgument, "call: call_id must be non-zero");
    }
    switch (p.type) {
        case CallSignalType::Offer:
        case CallSignalType::Answer:
            if (isAllZero(p.media_salt)) {
                return makeError(ErrorCode::InvalidArgument, "call: media_salt must be non-zero");
            }
            return okStatus();
        case CallSignalType::ModeChange:
            return okStatus();
        case CallSignalType::ProbeAck:
            if (p.rtt_ms > 60000u) {
                return makeError(ErrorCode::InvalidArgument, "call: rtt_ms out of range");
            }
            if (p.loss_pct_x100 > 10000u) {
                return makeError(ErrorCode::InvalidArgument, "call: loss_pct_x100 out of range");
            }
            if (p.estimated_kbps > 1000000u) {
                return makeError(ErrorCode::InvalidArgument, "call: estimated_kbps out of range");
            }
            if (p.timestamp_ms > kMaxTimeMsV2) {
                return makeError(ErrorCode::InvalidArgument, "call: timestamp_ms out of range");
            }
            return okStatus();
        case CallSignalType::Hangup:
        case CallSignalType::Decline:
        case CallSignalType::Busy:
            return validateReason(p.reason);
    }
    return makeError(ErrorCode::InvalidArgument, "call: unknown signal type");
}

}  // namespace

// ---- Jmena a parsovani vyctu ----

const char* callStateName(CallState state) noexcept {
    const auto idx = static_cast<size_t>(state);
    return idx < std::size(kCallStateNames) ? kCallStateNames[idx] : "unknown";
}

std::optional<CallState> parseCallState(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kCallStateNames); ++i) {
        if (name == kCallStateNames[i]) return static_cast<CallState>(i);
    }
    return std::nullopt;
}

const char* audioProfileName(AudioProfile profile) noexcept {
    const auto idx = static_cast<size_t>(profile);
    return idx < std::size(kAudioProfileNames) ? kAudioProfileNames[idx] : "unknown";
}

std::optional<AudioProfile> parseAudioProfile(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kAudioProfileNames); ++i) {
        if (name == kAudioProfileNames[i]) return static_cast<AudioProfile>(i);
    }
    return std::nullopt;
}

const char* videoResolutionName(VideoResolution res) noexcept {
    const auto idx = static_cast<size_t>(res);
    return idx < std::size(kVideoResolutionNames) ? kVideoResolutionNames[idx] : "unknown";
}

std::optional<VideoResolution> parseVideoResolution(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kVideoResolutionNames); ++i) {
        if (name == kVideoResolutionNames[i]) return static_cast<VideoResolution>(i);
    }
    return std::nullopt;
}

const char* callSignalTypeName(CallSignalType type) noexcept {
    const auto idx = static_cast<size_t>(type);
    return idx < std::size(kCallSignalTypeNames) ? kCallSignalTypeNames[idx] : "unknown";
}

std::optional<CallSignalType> parseCallSignalType(std::string_view name) noexcept {
    for (size_t i = 0; i < std::size(kCallSignalTypeNames); ++i) {
        if (name == kCallSignalTypeNames[i]) return static_cast<CallSignalType>(i);
    }
    return std::nullopt;
}

AudioProfileSpec audioProfileSpec(AudioProfile profile, uint8_t channels) noexcept {
    const uint8_t ch = (channels >= 2) ? 2 : 1;
    switch (profile) {
        case AudioProfile::VoiceOpus:
            return AudioProfileSpec{
                .profile               = AudioProfile::VoiceOpus,
                .sample_rate_hz        = 48000,
                .channels              = 1,
                .frame_duration_ms     = 20,
                .target_bitrate_kbps   = 32,
                .fec_enabled           = true,
                .dtx_enabled           = true,
                .voice_bandpass_filter = true,
                .uncompressed_pcm      = false,
            };
        case AudioProfile::MusicOpusHq:
            return AudioProfileSpec{
                .profile               = AudioProfile::MusicOpusHq,
                .sample_rate_hz        = 48000,
                .channels              = ch,
                .frame_duration_ms     = 20,
                .target_bitrate_kbps   = 160,
                .fec_enabled           = true,
                .dtx_enabled           = false,
                .voice_bandpass_filter = false,
                .uncompressed_pcm      = false,
            };
        case AudioProfile::MusicPcm48k:
            return AudioProfileSpec{
                .profile               = AudioProfile::MusicPcm48k,
                .sample_rate_hz        = 48000,
                .channels              = ch,
                .frame_duration_ms     = static_cast<uint16_t>(ch >= 2 ? 5 : 10),  // 960 B <= 1160 B bez fragmentace
                .target_bitrate_kbps   = static_cast<uint32_t>(768u * ch),
                .fec_enabled           = false,
                .dtx_enabled           = false,
                .voice_bandpass_filter = false,
                .uncompressed_pcm      = true,
            };
    }
    return AudioProfileSpec{};
}

// ---- Deterministicky CBOR kodek signalizace `call.1` ----

Result<codec::CborValue> encodeCallSignalPayload(const CallSignalPayload& payload) {
    if (const Status st = validateCallSignalPayload(payload); !st.ok()) return st;

    codec::CborValue m = codec::CborValue::map();
    m.set("op", codec::CborValue::text(callSignalTypeName(payload.type)));
    m.set("call_id", codec::CborValue::bytes(payload.call_id));

    switch (payload.type) {
        case CallSignalType::Offer:
            m.set("audio_profile", codec::CborValue::text(audioProfileName(payload.audio_profile)));
            m.set("video_enabled", codec::CborValue::boolean(payload.video_enabled));
            m.set("relay_fallback_allowed", codec::CborValue::boolean(payload.relay_fallback_allowed));
            m.set("media_salt", codec::CborValue::bytes(payload.media_salt));
            break;
        case CallSignalType::Answer:
            m.set("accepted_profile", codec::CborValue::text(audioProfileName(payload.audio_profile)));
            m.set("video_enabled", codec::CborValue::boolean(payload.video_enabled));
            m.set("media_salt", codec::CborValue::bytes(payload.media_salt));
            break;
        case CallSignalType::ModeChange:
            m.set("audio_profile", codec::CborValue::text(audioProfileName(payload.audio_profile)));
            m.set("video_enabled", codec::CborValue::boolean(payload.video_enabled));
            break;
        case CallSignalType::ProbeAck:
            m.set("rtt_ms", codec::CborValue::unsignedInteger(payload.rtt_ms));
            m.set("loss_pct_x100", codec::CborValue::unsignedInteger(payload.loss_pct_x100));
            m.set("estimated_kbps", codec::CborValue::unsignedInteger(payload.estimated_kbps));
            m.set("probe_seq", codec::CborValue::unsignedInteger(payload.probe_seq));
            m.set("timestamp_ms", codec::CborValue::unsignedInteger(payload.timestamp_ms));
            break;
        case CallSignalType::Hangup:
        case CallSignalType::Decline:
        case CallSignalType::Busy:
            m.set("reason", codec::CborValue::text(payload.reason));
            break;
    }
    return m;
}

Result<CallSignalPayload> decodeCallSignalPayload(const codec::CborValue& payload) {
    if (!payload.isMap()) {
        return makeError(ErrorCode::Format, "call: payload must be CBOR map");
    }
    const auto* op_v = payload.find("op");
    const auto* id_v = payload.find("call_id");
    if (op_v == nullptr || !op_v->isText() || id_v == nullptr || !id_v->isBytesOfSize(16)) {
        return makeError(ErrorCode::Format, "call: missing or invalid op/call_id");
    }
    const auto type = parseCallSignalType(op_v->asText());
    if (!type) {
        return makeError(ErrorCode::Format, "call: unknown signal op");
    }

    CallSignalPayload out;
    out.type = *type;
    std::memcpy(out.call_id.data(), id_v->asBytes().data(), 16);

    switch (*type) {
        case CallSignalType::Offer: {
            if (!payload.hasExactKeys({"op", "call_id", "audio_profile", "video_enabled",
                                       "relay_fallback_allowed", "media_salt"})) {
                return makeError(ErrorCode::Format, "call: invalid Offer keys");
            }
            const auto* prof_v  = payload.find("audio_profile");
            const auto* vid_v   = payload.find("video_enabled");
            const auto* relay_v = payload.find("relay_fallback_allowed");
            const auto* salt_v  = payload.find("media_salt");
            if (!prof_v->isText() || !vid_v->isBoolean() || !relay_v->isBoolean() || !salt_v->isBytesOfSize(32)) {
                return makeError(ErrorCode::Format, "call: invalid Offer field types");
            }
            const auto prof = parseAudioProfile(prof_v->asText());
            if (!prof) return makeError(ErrorCode::Format, "call: unknown audio_profile");
            out.audio_profile          = *prof;
            out.video_enabled          = vid_v->asBoolean();
            out.relay_fallback_allowed = relay_v->asBoolean();
            std::memcpy(out.media_salt.data(), salt_v->asBytes().data(), 32);
            break;
        }
        case CallSignalType::Answer: {
            if (!payload.hasExactKeys({"op", "call_id", "accepted_profile", "video_enabled", "media_salt"})) {
                return makeError(ErrorCode::Format, "call: invalid Answer keys");
            }
            const auto* prof_v = payload.find("accepted_profile");
            const auto* vid_v  = payload.find("video_enabled");
            const auto* salt_v = payload.find("media_salt");
            if (!prof_v->isText() || !vid_v->isBoolean() || !salt_v->isBytesOfSize(32)) {
                return makeError(ErrorCode::Format, "call: invalid Answer field types");
            }
            const auto prof = parseAudioProfile(prof_v->asText());
            if (!prof) return makeError(ErrorCode::Format, "call: unknown accepted_profile");
            out.audio_profile = *prof;
            out.video_enabled = vid_v->asBoolean();
            std::memcpy(out.media_salt.data(), salt_v->asBytes().data(), 32);
            break;
        }
        case CallSignalType::ModeChange: {
            if (!payload.hasExactKeys({"op", "call_id", "audio_profile", "video_enabled"})) {
                return makeError(ErrorCode::Format, "call: invalid ModeChange keys");
            }
            const auto* prof_v = payload.find("audio_profile");
            const auto* vid_v  = payload.find("video_enabled");
            if (!prof_v->isText() || !vid_v->isBoolean()) {
                return makeError(ErrorCode::Format, "call: invalid ModeChange field types");
            }
            const auto prof = parseAudioProfile(prof_v->asText());
            if (!prof) return makeError(ErrorCode::Format, "call: unknown audio_profile");
            out.audio_profile = *prof;
            out.video_enabled = vid_v->asBoolean();
            break;
        }
        case CallSignalType::ProbeAck: {
            if (!payload.hasExactKeys({"op", "call_id", "rtt_ms", "loss_pct_x100",
                                       "estimated_kbps", "probe_seq", "timestamp_ms"})) {
                return makeError(ErrorCode::Format, "call: invalid ProbeAck keys");
            }
            const auto* rtt_v  = payload.find("rtt_ms");
            const auto* loss_v = payload.find("loss_pct_x100");
            const auto* kbps_v = payload.find("estimated_kbps");
            const auto* seq_v  = payload.find("probe_seq");
            const auto* ts_v   = payload.find("timestamp_ms");
            if (!rtt_v->isUnsigned() || !loss_v->isUnsigned() || !kbps_v->isUnsigned() ||
                !seq_v->isUnsigned() || !ts_v->isUnsigned()) {
                return makeError(ErrorCode::Format, "call: invalid ProbeAck field types");
            }
            if (rtt_v->asUnsigned() > 60000u || loss_v->asUnsigned() > 10000u || kbps_v->asUnsigned() > 1000000u) {
                return makeError(ErrorCode::Format, "call: ProbeAck metric out of range");
            }
            out.rtt_ms         = static_cast<uint32_t>(rtt_v->asUnsigned());
            out.loss_pct_x100  = static_cast<uint16_t>(loss_v->asUnsigned());
            out.estimated_kbps = static_cast<uint32_t>(kbps_v->asUnsigned());
            out.probe_seq      = seq_v->asUnsigned();
            out.timestamp_ms   = ts_v->asUnsigned();
            break;
        }
        case CallSignalType::Hangup:
        case CallSignalType::Decline:
        case CallSignalType::Busy: {
            if (!payload.hasExactKeys({"op", "call_id", "reason"})) {
                return makeError(ErrorCode::Format, "call: invalid termination signal keys");
            }
            const auto* reason_v = payload.find("reason");
            if (!reason_v->isText()) {
                return makeError(ErrorCode::Format, "call: invalid reason type");
            }
            out.reason = std::string(reason_v->asText());
            break;
        }
    }

    if (const Status st = validateCallSignalPayload(out); !st.ok()) {
        return makeError(ErrorCode::Format, st.message);
    }
    return out;
}

// ---- PcmPassThroughCodec ----

PcmPassThroughCodec::PcmPassThroughCodec(uint8_t channels, uint16_t frame_duration_ms)
    : spec_(audioProfileSpec(AudioProfile::MusicPcm48k, channels)) {
    if (frame_duration_ms >= 5 && frame_duration_ms <= 10) {
        const size_t bytes = (static_cast<size_t>(spec_.sample_rate_hz) * frame_duration_ms / 1000u) *
                             spec_.channels * 2u;
        if (bytes <= kMaxMediaDatagramBytes) {
            spec_.frame_duration_ms = frame_duration_ms;
        }
    }
}

size_t PcmPassThroughCodec::expectedSamplesPerFrame() const noexcept {
    return (static_cast<size_t>(spec_.sample_rate_hz) * spec_.frame_duration_ms / 1000u) * spec_.channels;
}

Status PcmPassThroughCodec::configure(const AudioProfileSpec& spec) {
    if (spec.profile != AudioProfile::MusicPcm48k || !spec.uncompressed_pcm) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: requires MusicPcm48k profile");
    }
    if (spec.sample_rate_hz != 48000u) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: sample_rate_hz must be 48000");
    }
    if (spec.channels != 1u && spec.channels != 2u) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: channels must be 1 or 2");
    }
    if (spec.frame_duration_ms < 5u || spec.frame_duration_ms > 10u) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: frame_duration_ms must be 5..10");
    }
    const size_t frame_bytes = (static_cast<size_t>(spec.sample_rate_hz) * spec.frame_duration_ms / 1000u) *
                               spec.channels * 2u;
    if (frame_bytes > kMaxMediaDatagramBytes) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: frame exceeds 1160 B datagram limit");
    }
    spec_ = spec;
    return okStatus();
}

Result<std::vector<uint8_t>> PcmPassThroughCodec::encode(std::span<const int16_t> pcm_samples) {
    const size_t max_samples = kMaxMediaDatagramBytes / 2u;
    if (pcm_samples.empty() || pcm_samples.size() > max_samples || (pcm_samples.size() % spec_.channels) != 0) {
        return makeError(ErrorCode::InvalidArgument, "pcm codec: invalid sample count");
    }
    std::vector<uint8_t> out(pcm_samples.size() * 2u);
    for (size_t i = 0; i < pcm_samples.size(); ++i) {
        const auto u = static_cast<uint16_t>(pcm_samples[i]);
        out[2u * i]      = static_cast<uint8_t>(u & 0xFFu);
        out[2u * i + 1u] = static_cast<uint8_t>((u >> 8) & 0xFFu);
    }
    return out;
}

Result<std::vector<int16_t>> PcmPassThroughCodec::decode(ByteView encoded_frame) {
    if (encoded_frame.empty() || encoded_frame.size() > kMaxMediaDatagramBytes ||
        (encoded_frame.size() % (2u * spec_.channels)) != 0) {
        return makeError(ErrorCode::Format, "pcm codec: invalid encoded frame length");
    }
    const size_t count = encoded_frame.size() / 2u;
    std::vector<int16_t> out(count);
    for (size_t i = 0; i < count; ++i) {
        const auto u = static_cast<uint16_t>(
            static_cast<uint16_t>(encoded_frame[2u * i]) |
            (static_cast<uint16_t>(encoded_frame[2u * i + 1u]) << 8));
        out[i] = static_cast<int16_t>(u);
    }
    return out;
}

// ---- BandwidthEstimator ----

BandwidthEstimator::BandwidthEstimator(BandwidthEstimatorConfig cfg) : cfg_(cfg) {
    if (!std::isfinite(cfg_.ewma_alpha) || cfg_.ewma_alpha <= 0.0 || cfg_.ewma_alpha > 1.0) {
        cfg_.ewma_alpha = kDefaultEwmaAlpha;
    }
    if (!std::isfinite(cfg_.loss_downgrade_threshold) ||
        cfg_.loss_downgrade_threshold < 0.0 ||
        cfg_.loss_downgrade_threshold > 100.0) {
        cfg_.loss_downgrade_threshold = kDefaultLossDowngradePct;
    }
}

void BandwidthEstimator::reset() noexcept {
    initialized_ = false;
    ewma_kbps_   = 0.0;
    ewma_rtt_ms_ = 0.0;
    ewma_loss_pct_ = 0.0;
    current_tier_ = music_mode_ ? Tier::MusicOpusHq : Tier::VoiceOnly;
    pending_upgrade_tier_.reset();
    upgrade_since_ms_ = 0;
}

void BandwidthEstimator::setVideoRequested(bool enabled) noexcept {
    video_requested_ = enabled;
    if (!music_mode_ && !video_requested_) {
        current_tier_ = Tier::VoiceOnly;
        pending_upgrade_tier_.reset();
    }
}

void BandwidthEstimator::setMusicMode(bool enabled, uint8_t channels) noexcept {
    music_mode_     = enabled;
    music_channels_ = (channels >= 2) ? 2 : 1;
    pending_upgrade_tier_.reset();

    if (music_mode_) {
        // V hudebnim rezimu ma audio absolutni prioritu pred videem.
        const uint32_t threshold = (music_channels_ >= 2)
                                       ? kBandwidthMusicPcmStereoKbps
                                       : kBandwidthMusicPcmMonoKbps;
        if (initialized_ && ewma_kbps_ >= threshold && ewma_loss_pct_ <= cfg_.loss_downgrade_threshold) {
            current_tier_ = Tier::MusicPcm48k;
        } else {
            current_tier_ = Tier::MusicOpusHq;
        }
    } else {
        current_tier_ = Tier::VoiceOnly;
        if (initialized_) {
            current_tier_ = targetTierForCurrentMetrics();
        }
    }
}

BandwidthEstimator::Tier BandwidthEstimator::targetTierForCurrentMetrics() const noexcept {
    if (music_mode_) {
        const uint32_t threshold = (music_channels_ >= 2)
                                       ? kBandwidthMusicPcmStereoKbps
                                       : kBandwidthMusicPcmMonoKbps;
        if (ewma_kbps_ >= threshold && ewma_loss_pct_ <= cfg_.loss_downgrade_threshold) {
            return Tier::MusicPcm48k;
        }
        return Tier::MusicOpusHq;
    }

    if (!video_requested_ || ewma_kbps_ < kBandwidthVoiceVideo360pKbps) {
        return Tier::VoiceOnly;
    }
    if (ewma_kbps_ >= kBandwidthVoiceVideo720pKbps) {
        return Tier::VoiceVideo720p;
    }
    return Tier::VoiceVideo360p;
}

CallMediaDecision BandwidthEstimator::decisionForTier(Tier tier) const {
    CallMediaDecision d;
    switch (tier) {
        case Tier::VoiceOnly:
            d.audio_profile    = AudioProfile::VoiceOpus;
            d.video_resolution = VideoResolution::Off;
            break;
        case Tier::VoiceVideo360p:
            d.audio_profile    = AudioProfile::VoiceOpus;
            d.video_resolution = VideoResolution::Video360p;
            break;
        case Tier::VoiceVideo720p:
            d.audio_profile    = AudioProfile::VoiceOpus;
            d.video_resolution = VideoResolution::Video720p;
            break;
        case Tier::MusicOpusHq:
            d.audio_profile         = AudioProfile::MusicOpusHq;
            d.video_resolution      = VideoResolution::Off;
            d.music_fallback_notice = true;
            d.notice                = "Nedostatecne pasmo pro nekomprimovane 48 kHz PCM; pouzito MusicOpusHq (160 kbps).";
            break;
        case Tier::MusicPcm48k:
            d.audio_profile         = AudioProfile::MusicPcm48k;
            d.video_resolution      = VideoResolution::Off;
            d.music_fallback_notice = false;
            break;
    }
    return d;
}

CallMediaDecision BandwidthEstimator::onSample(const NetworkProbeSample& sample) {
    // Fail-safe pri NaN/Inf ztratovosti -> 100 % ztrata (okamzity downgrade).
    const double clamped_loss = std::isfinite(sample.loss_pct)
                                    ? std::clamp(sample.loss_pct, 0.0, 100.0)
                                    : 100.0;
    if (!initialized_) {
        initialized_   = true;
        ewma_kbps_     = static_cast<double>(sample.throughput_kbps);
        ewma_rtt_ms_   = static_cast<double>(sample.rtt_ms);
        ewma_loss_pct_ = clamped_loss;
    } else {
        const double a = cfg_.ewma_alpha;
        ewma_kbps_     = a * static_cast<double>(sample.throughput_kbps) + (1.0 - a) * ewma_kbps_;
        ewma_rtt_ms_   = a * static_cast<double>(sample.rtt_ms) + (1.0 - a) * ewma_rtt_ms_;
        ewma_loss_pct_ = a * clamped_loss + (1.0 - a) * ewma_loss_pct_;
    }

    // Okamzity downgrade pri ztratovosti > 5 %.
    if (clamped_loss > cfg_.loss_downgrade_threshold || ewma_loss_pct_ > cfg_.loss_downgrade_threshold) {
        pending_upgrade_tier_.reset();
        if (music_mode_) {
            current_tier_ = Tier::MusicOpusHq;
        } else {
            if (ewma_kbps_ < kBandwidthVoiceVideo360pKbps || current_tier_ == Tier::VoiceVideo360p) {
                current_tier_ = Tier::VoiceOnly;
            } else if (current_tier_ == Tier::VoiceVideo720p) {
                current_tier_ = Tier::VoiceVideo360p;
            }
        }
        return decisionForTier(current_tier_);
    }

    const Tier target = targetTierForCurrentMetrics();
    if (static_cast<uint8_t>(target) < static_cast<uint8_t>(current_tier_)) {
        // Okamzity downgrade pri nedostatku pasma.
        current_tier_ = target;
        pending_upgrade_tier_.reset();
    } else if (target == current_tier_) {
        pending_upgrade_tier_.reset();
    } else {
        // Upgrade az po `upgrade_hold_ms` (vychozi 3 s) stabilniho nadbytku pasma.
        // Pri vyssim cilovem tieru nebo ne-monotonnim casovem razitku resetuj casovac.
        if (!pending_upgrade_tier_.has_value() ||
            static_cast<uint8_t>(target) > static_cast<uint8_t>(*pending_upgrade_tier_) ||
            sample.timestamp_ms < upgrade_since_ms_) {
            pending_upgrade_tier_ = target;
            upgrade_since_ms_     = sample.timestamp_ms;
        } else {
            pending_upgrade_tier_ = target;
            if ((sample.timestamp_ms - upgrade_since_ms_) >= cfg_.upgrade_hold_ms) {
                current_tier_ = target;
                pending_upgrade_tier_.reset();
            }
        }
    }

    return decisionForTier(current_tier_);
}

CallMediaDecision BandwidthEstimator::currentDecision() const {
    return decisionForTier(current_tier_);
}

// ---- NalPacketizer & NalReassembler ----

Result<std::vector<std::vector<uint8_t>>> NalPacketizer::fragment(
    uint32_t frame_id, ByteView nal_unit, bool keyframe, size_t max_datagram_bytes) {
    if (nal_unit.empty()) {
        return makeError(ErrorCode::InvalidArgument, "nal: empty NAL unit");
    }
    if (max_datagram_bytes <= kNalHeaderBytes || max_datagram_bytes > kMaxMediaDatagramBytes) {
        return makeError(ErrorCode::InvalidArgument, "nal: max_datagram_bytes out of range");
    }
    const size_t max_payload = max_datagram_bytes - kNalHeaderBytes;
    if (nal_unit.size() > kMaxNalFragments * max_payload) {
        return makeError(ErrorCode::InvalidArgument, "nal: NAL unit too large");
    }
    const size_t frag_count = 1u + (nal_unit.size() - 1u) / max_payload;

    std::vector<std::vector<uint8_t>> packets;
    packets.reserve(frag_count);
    for (size_t idx = 0; idx < frag_count; ++idx) {
        const size_t offset = idx * max_payload;
        const size_t chunk  = std::min(max_payload, nal_unit.size() - offset);
        std::vector<uint8_t> pkt(kNalHeaderBytes + chunk);
        writeBe32(pkt.data(), frame_id);
        writeBe16(pkt.data() + 4, static_cast<uint16_t>(idx));
        writeBe16(pkt.data() + 6, static_cast<uint16_t>(frag_count));
        uint8_t flags = 0;
        if (keyframe) flags |= kNalFlagKeyframe;
        if (idx + 1u == frag_count) flags |= kNalFlagEnd;
        pkt[8] = flags;
        pkt[9] = 0;
        writeBe16(pkt.data() + 10, static_cast<uint16_t>(chunk));
        std::memcpy(pkt.data() + kNalHeaderBytes, nal_unit.data() + offset, chunk);
        packets.push_back(std::move(pkt));
    }
    return packets;
}

NalReassembler::NalReassembler(VideoCodecPort* video_codec) noexcept : video_codec_(video_codec) {}

void NalReassembler::reset() noexcept {
    has_active_frame_       = false;
    active_frame_id_        = 0;
    expected_frags_         = 0;
    active_keyframe_        = false;
    fragments_.clear();
    received_mask_.clear();
    received_count_         = 0;
    has_completed_          = false;
    last_completed_frame_id_ = 0;
    pli_count_              = 0;
}

void NalReassembler::triggerPli(NalReassembleResult& out) {
    out.packet_loss_detected = true;
    out.pli_requested        = true;
    ++pli_count_;
    if (video_codec_ != nullptr) {
        video_codec_->requestKeyframe();
    }
}

// Poznamka: Vstupni datagramy jsou predem autentizovany vrstvou `NoiseDatagramLink`.
Result<NalReassembleResult> NalReassembler::onDatagram(ByteView datagram) {
    if (datagram.size() < kNalHeaderBytes || datagram.size() > kMaxMediaDatagramBytes) {
        return makeError(ErrorCode::Format, "nal: datagram size out of range");
    }
    const uint32_t frame_id    = readBe32(datagram.data());
    const uint16_t frag_index  = readBe16(datagram.data() + 4);
    const uint16_t frag_count  = readBe16(datagram.data() + 6);
    const uint8_t  flags       = datagram[8];
    const uint8_t  reserved    = datagram[9];
    const uint16_t payload_len = readBe16(datagram.data() + 10);

    if (reserved != 0 || (flags & ~(kNalFlagKeyframe | kNalFlagEnd)) != 0 ||
        frag_count == 0 || frag_count > kMaxNalFragments ||
        frag_index >= frag_count || payload_len == 0 ||
        static_cast<size_t>(payload_len) != datagram.size() - kNalHeaderBytes) {
        return makeError(ErrorCode::Format, "nal: malformed fragment header");
    }

    const bool is_end = (flags & kNalFlagEnd) != 0;
    if (is_end != (frag_index + 1u == frag_count)) {
        return makeError(ErrorCode::Format, "nal: inconsistent end flag");
    }

    NalReassembleResult res;
    res.frame_id = frame_id;
    res.keyframe = (flags & kNalFlagKeyframe) != 0;

    if (has_completed_ && !has_active_frame_ && frameSeqDiff(frame_id, last_completed_frame_id_) <= 0) {
        return res;  // Zastaraly/duplicitni datagram (RFC 1982 wraparound-safe).
    }
    if (has_active_frame_ && frameSeqDiff(frame_id, active_frame_id_) < 0) {
        return res;  // Zastaraly datagram.
    }

    if (has_active_frame_ && frameSeqDiff(frame_id, active_frame_id_) > 0) {
        // Predchozi snimek nebyl kompletni -> ztrata paketu -> PLI!
        triggerPli(res);
        has_active_frame_ = false;
    } else if (!has_active_frame_ && has_completed_ && frameSeqDiff(frame_id, last_completed_frame_id_) > 1) {
        // Preskoceny cely snimek -> ztrata paketu -> PLI!
        triggerPli(res);
    }

    if (!has_active_frame_) {
        has_active_frame_ = true;
        active_frame_id_  = frame_id;
        expected_frags_   = frag_count;
        active_keyframe_  = res.keyframe;
        fragments_.assign(frag_count, {});
        received_mask_.assign(frag_count, 0);
        received_count_ = 0;
    } else if (expected_frags_ != frag_count || active_keyframe_ != res.keyframe) {
        return makeError(ErrorCode::Format, "nal: inconsistent fragment metadata for active frame");
    }

    if (received_mask_[frag_index] == 0) {
        fragments_[frag_index].assign(datagram.data() + kNalHeaderBytes,
                                      datagram.data() + kNalHeaderBytes + payload_len);
        received_mask_[frag_index] = 1;
        ++received_count_;
    }

    if (received_count_ == expected_frags_) {
        size_t total_size = 0;
        for (const auto& f : fragments_) total_size += f.size();
        std::vector<uint8_t> assembled;
        assembled.reserve(total_size);
        for (const auto& f : fragments_) {
            assembled.insert(assembled.end(), f.begin(), f.end());
        }
        res.complete_nal         = std::move(assembled);
        res.keyframe             = active_keyframe_;
        has_completed_           = true;
        last_completed_frame_id_ = active_frame_id_;
        has_active_frame_        = false;
        fragments_.clear();
        received_mask_.clear();
        received_count_ = 0;
    }

    return res;
}

// ---- CallEngine ----

CallEngine::CallEngine(PlatformCallPort* platform_port) : platform_port_(platform_port) {}

CallEngine::~CallEngine() {
    wipeSecrets();
}

void CallEngine::wipeSecrets() noexcept {
    crypto::secureZero(local_salt_.data(), local_salt_.size());
    crypto::secureZero(remote_salt_.data(), remote_salt_.size());
    media_key_tx_ = crypto::SecretBytes{};
    media_key_rx_ = crypto::SecretBytes{};
}

void CallEngine::enterEnded(std::string_view reason, uint64_t now_ms) noexcept {
    const CallId ended_id = active_call_id_;
    state_                = CallState::Ended;
    state_updated_at_ms_  = now_ms;
    wipeSecrets();
    if (platform_port_ != nullptr) {
        platform_port_->onCallEnded(ended_id, reason);
    }
}

Status CallEngine::deriveMediaKeys(bool is_initiator) {
    if (isAllZero(local_salt_) || isAllZero(remote_salt_)) {
        return makeError(ErrorCode::InvalidArgument, "call: missing media_salt for key derivation");
    }
    if (crypto::constantTimeEqual(local_salt_, remote_salt_)) {
        return makeError(ErrorCode::VerificationFailed, "call: local and remote media_salt must differ");
    }
    std::array<uint8_t, 64> ikm{};
    if (is_initiator) {
        std::memcpy(ikm.data(), local_salt_.data(), 32);
        std::memcpy(ikm.data() + 32, remote_salt_.data(), 32);
    } else {
        std::memcpy(ikm.data(), remote_salt_.data(), 32);
        std::memcpy(ikm.data() + 32, local_salt_.data(), 32);
    }

    static constexpr uint8_t kInfoI2R[] = "apchat-call-v2-i2r";
    static constexpr uint8_t kInfoR2I[] = "apchat-call-v2-r2i";

    auto k_i2r = crypto::hkdfSha256(active_call_id_, ikm, ByteView(kInfoI2R, sizeof(kInfoI2R)), kMediaKeyBytes);
    auto k_r2i = crypto::hkdfSha256(active_call_id_, ikm, ByteView(kInfoR2I, sizeof(kInfoR2I)), kMediaKeyBytes);
    crypto::secureZero(ikm.data(), ikm.size());

    if (!k_i2r.ok()) return k_i2r.error();
    if (!k_r2i.ok()) return k_r2i.error();

    if (is_initiator) {
        media_key_tx_ = std::move(k_i2r.value());
        media_key_rx_ = std::move(k_r2i.value());
    } else {
        media_key_tx_ = std::move(k_r2i.value());
        media_key_rx_ = std::move(k_i2r.value());
    }
    return okStatus();
}

std::optional<CallId> CallEngine::activeCallId() const noexcept {
    if (state_ == CallState::Idle) return std::nullopt;
    return active_call_id_;
}

Result<CallSignalPayload> CallEngine::startOutgoingCall(const ConversationId&        conv_id,
                                                        const CallId&                call_id,
                                                        AudioProfile                 profile,
                                                        bool                         video_enabled,
                                                        bool                         relay_fallback_allowed,
                                                        const MediaSalt&             local_salt,
                                                        uint64_t                     now_ms,
                                                        uint8_t                      music_channels,
                                                        const std::optional<UserFp>& expected_peer_fp) {
    if (state_ != CallState::Idle && state_ != CallState::Ended) {
        return makeError(ErrorCode::Busy, "call: cannot start outgoing call while another call is active");
    }
    if (isAllZero(call_id) || isAllZero(local_salt)) {
        return makeError(ErrorCode::InvalidArgument, "call: call_id and local_salt must be non-zero");
    }
    if (expected_peer_fp.has_value() && isAllZero(*expected_peer_fp)) {
        return makeError(ErrorCode::InvalidArgument, "call: expected_peer_fp must be non-zero");
    }

    wipeSecrets();
    state_                  = CallState::OutgoingRinging;
    is_initiator_           = true;
    active_call_id_         = call_id;
    active_conv_id_         = conv_id;
    peer_user_fp_           = expected_peer_fp.value_or(UserFp{});
    audio_profile_          = profile;
    music_channels_         = (music_channels >= 2) ? 2 : 1;
    video_enabled_          = video_enabled;
    relay_fallback_allowed_ = relay_fallback_allowed;
    state_updated_at_ms_    = now_ms;
    has_probe_seq_          = false;
    last_probe_seq_         = 0;
    local_salt_             = local_salt;

    bw_estimator_.reset();
    bw_estimator_.setVideoRequested(video_enabled);
    bw_estimator_.setMusicMode(profile == AudioProfile::MusicPcm48k || profile == AudioProfile::MusicOpusHq,
                               music_channels_);

    if (platform_port_ != nullptr) {
        platform_port_->onOutgoingCallStarted(call_id, conv_id);
    }

    CallSignalPayload offer;
    offer.type                   = CallSignalType::Offer;
    offer.call_id                = call_id;
    offer.audio_profile          = profile;
    offer.video_enabled          = video_enabled;
    offer.relay_fallback_allowed = relay_fallback_allowed;
    offer.media_salt             = local_salt;
    return offer;
}

Result<CallSignalPayload> CallEngine::acceptIncomingCall(const CallId&    call_id,
                                                         AudioProfile     accepted_profile,
                                                         bool             video_enabled,
                                                         const MediaSalt& local_salt,
                                                         uint64_t         now_ms,
                                                         uint8_t          music_channels) {
    if (state_ != CallState::IncomingRinging) {
        return makeError(ErrorCode::InvalidArgument, "call: accept requires IncomingRinging state");
    }
    if (call_id != active_call_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: call_id mismatch on accept");
    }
    if (isAllZero(local_salt)) {
        return makeError(ErrorCode::InvalidArgument, "call: local_salt must be non-zero");
    }

    local_salt_          = local_salt;
    audio_profile_       = accepted_profile;
    music_channels_      = (music_channels >= 2) ? 2 : 1;
    video_enabled_       = video_enabled;
    state_updated_at_ms_ = now_ms;

    if (const Status st = deriveMediaKeys(false); !st.ok()) {
        enterEnded("error", now_ms);
        return st;
    }

    state_ = CallState::Connecting;
    bw_estimator_.setVideoRequested(video_enabled);
    bw_estimator_.setMusicMode(accepted_profile == AudioProfile::MusicPcm48k ||
                               accepted_profile == AudioProfile::MusicOpusHq,
                               music_channels_);

    CallSignalPayload answer;
    answer.type          = CallSignalType::Answer;
    answer.call_id       = call_id;
    answer.audio_profile = accepted_profile;
    answer.video_enabled = video_enabled;
    answer.media_salt    = local_salt;
    return answer;
}

Result<CallSignalPayload> CallEngine::declineIncomingCall(const CallId& call_id,
                                                          std::string   reason,
                                                          uint64_t      now_ms) {
    if (state_ != CallState::IncomingRinging) {
        return makeError(ErrorCode::InvalidArgument, "call: decline requires IncomingRinging state");
    }
    if (call_id != active_call_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: call_id mismatch on decline");
    }
    if (const Status st = validateReason(reason); !st.ok()) return st;

    enterEnded(reason, now_ms);

    CallSignalPayload sig;
    sig.type    = CallSignalType::Decline;
    sig.call_id = call_id;
    sig.reason  = std::move(reason);
    return sig;
}

Status CallEngine::markConnected(const CallId& call_id, uint64_t now_ms) {
    if (state_ != CallState::Connecting) {
        return makeError(ErrorCode::InvalidArgument, "call: markConnected requires Connecting state");
    }
    if (call_id != active_call_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: call_id mismatch on markConnected");
    }
    state_               = CallState::Active;
    state_updated_at_ms_ = now_ms;
    if (platform_port_ != nullptr) {
        platform_port_->onCallConnected(call_id);
    }
    return okStatus();
}

Result<CallSignalPayload> CallEngine::changeMode(const CallId& call_id,
                                                 AudioProfile  profile,
                                                 bool          video_enabled,
                                                 uint64_t      now_ms,
                                                 uint8_t       music_channels) {
    if (state_ != CallState::Active) {
        return makeError(ErrorCode::InvalidArgument, "call: changeMode requires Active state");
    }
    if (call_id != active_call_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: call_id mismatch on changeMode");
    }

    audio_profile_       = profile;
    music_channels_      = (music_channels >= 2) ? 2 : 1;
    video_enabled_       = video_enabled;
    state_updated_at_ms_ = now_ms;

    bw_estimator_.setVideoRequested(video_enabled);
    bw_estimator_.setMusicMode(profile == AudioProfile::MusicPcm48k || profile == AudioProfile::MusicOpusHq,
                               music_channels_);

    if (platform_port_ != nullptr) {
        platform_port_->onCallModeChanged(call_id, profile, video_enabled);
    }

    CallSignalPayload sig;
    sig.type          = CallSignalType::ModeChange;
    sig.call_id       = call_id;
    sig.audio_profile = profile;
    sig.video_enabled = video_enabled;
    return sig;
}

Result<CallSignalPayload> CallEngine::hangup(const CallId& call_id,
                                             std::string   reason,
                                             uint64_t      now_ms) {
    if (state_ == CallState::Idle || state_ == CallState::Ended) {
        return makeError(ErrorCode::InvalidArgument, "call: no active call to hangup");
    }
    if (call_id != active_call_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: call_id mismatch on hangup");
    }
    if (const Status st = validateReason(reason); !st.ok()) return st;

    enterEnded(reason, now_ms);

    CallSignalPayload sig;
    sig.type    = CallSignalType::Hangup;
    sig.call_id = call_id;
    sig.reason  = std::move(reason);
    return sig;
}

Status CallEngine::resetToIdle() {
    if (state_ != CallState::Ended && state_ != CallState::Idle) {
        return makeError(ErrorCode::InvalidArgument, "call: resetToIdle requires Ended or Idle state");
    }
    wipeSecrets();
    state_                  = CallState::Idle;
    is_initiator_           = false;
    active_call_id_         = CallId{};
    active_conv_id_         = ConversationId{};
    peer_user_fp_           = UserFp{};
    audio_profile_          = AudioProfile::VoiceOpus;
    music_channels_         = 1;
    video_enabled_          = false;
    relay_fallback_allowed_ = true;
    state_updated_at_ms_    = 0;
    has_probe_seq_          = false;
    last_probe_seq_         = 0;
    bw_estimator_.reset();
    return okStatus();
}

Status CallEngine::onRemoteSignal(const ConversationId&    conv_id,
                                  const UserFp&            sender_user_fp,
                                  const CallSignalPayload& signal,
                                  uint64_t                 now_ms) {
    if (isAllZero(sender_user_fp)) {
        return makeError(ErrorCode::InvalidArgument, "call: sender_user_fp must be non-zero");
    }
    if (const Status st = validateCallSignalPayload(signal); !st.ok()) return st;

    if (signal.type == CallSignalType::Offer) {
        if (state_ == CallState::OutgoingRinging && conv_id == active_conv_id_) {
            // Glare (soubezny Offer z obou stran): deterministicky tie-breaker podle call_id.
            // Vetsi call_id vyhrava jako iniciator.
            if (!isAllZero(peer_user_fp_) && sender_user_fp != peer_user_fp_) {
                return makeError(ErrorCode::VerificationFailed, "call: sender_user_fp mismatch on glare");
            }
            if (!(signal.call_id > active_call_id_)) {
                return makeError(ErrorCode::Busy, "call: glare tie-breaker keeps local outgoing call");
            }
            // Prichozi Offer ma vyssi call_id -> ciste prejdeme do IncomingRinging.
        } else if (state_ != CallState::Idle && state_ != CallState::Ended) {
            return makeError(ErrorCode::Busy, "call: busy with another call");
        }
        wipeSecrets();
        state_                  = CallState::IncomingRinging;
        is_initiator_           = false;
        active_call_id_         = signal.call_id;
        active_conv_id_         = conv_id;
        peer_user_fp_           = sender_user_fp;
        audio_profile_          = signal.audio_profile;
        music_channels_         = 1;
        video_enabled_          = signal.video_enabled;
        relay_fallback_allowed_ = signal.relay_fallback_allowed;
        remote_salt_            = signal.media_salt;
        state_updated_at_ms_    = now_ms;
        has_probe_seq_          = false;
        last_probe_seq_         = 0;

        bw_estimator_.reset();
        bw_estimator_.setVideoRequested(video_enabled_);
        bw_estimator_.setMusicMode(audio_profile_ == AudioProfile::MusicPcm48k ||
                                   audio_profile_ == AudioProfile::MusicOpusHq,
                                   music_channels_);

        if (platform_port_ != nullptr) {
            platform_port_->onIncomingCall(signal.call_id, conv_id, audio_profile_, video_enabled_);
        }
        return okStatus();
    }

    // Vsechny ostatni signaly vyzaduju aktivni hovor se shodnym call_id, conversation_id i peer_user_fp.
    if (state_ == CallState::Idle || state_ == CallState::Ended) {
        return makeError(ErrorCode::InvalidArgument, "call: no active call for signal");
    }
    if (signal.call_id != active_call_id_ || conv_id != active_conv_id_) {
        return makeError(ErrorCode::VerificationFailed, "call: foreign call_id or conversation_id");
    }
    if (!isAllZero(peer_user_fp_) && sender_user_fp != peer_user_fp_) {
        return makeError(ErrorCode::VerificationFailed, "call: sender_user_fp mismatch");
    }

    switch (signal.type) {
        case CallSignalType::Answer:
            if (state_ != CallState::OutgoingRinging || !is_initiator_) {
                return makeError(ErrorCode::InvalidArgument, "call: Answer requires OutgoingRinging state");
            }
            peer_user_fp_        = sender_user_fp;
            audio_profile_       = signal.audio_profile;
            video_enabled_       = signal.video_enabled;
            remote_salt_         = signal.media_salt;
            state_updated_at_ms_ = now_ms;
            if (const Status st = deriveMediaKeys(true); !st.ok()) {
                enterEnded("error", now_ms);
                return st;
            }
            state_ = CallState::Connecting;
            bw_estimator_.setVideoRequested(video_enabled_);
            bw_estimator_.setMusicMode(audio_profile_ == AudioProfile::MusicPcm48k ||
                                       audio_profile_ == AudioProfile::MusicOpusHq,
                                       music_channels_);
            return okStatus();

        case CallSignalType::ModeChange:
            if (state_ != CallState::Active && state_ != CallState::Connecting) {
                return makeError(ErrorCode::InvalidArgument, "call: ModeChange requires Active/Connecting state");
            }
            audio_profile_       = signal.audio_profile;
            video_enabled_       = signal.video_enabled;
            state_updated_at_ms_ = now_ms;
            bw_estimator_.setVideoRequested(video_enabled_);
            bw_estimator_.setMusicMode(audio_profile_ == AudioProfile::MusicPcm48k ||
                                       audio_profile_ == AudioProfile::MusicOpusHq,
                                       music_channels_);
            if (platform_port_ != nullptr) {
                platform_port_->onCallModeChanged(active_call_id_, audio_profile_, video_enabled_);
            }
            return okStatus();

        case CallSignalType::ProbeAck:
            if (state_ != CallState::Active && state_ != CallState::Connecting) {
                return makeError(ErrorCode::InvalidArgument, "call: ProbeAck requires Active/Connecting state");
            }
            if (has_probe_seq_ && signal.probe_seq <= last_probe_seq_) {
                return makeError(ErrorCode::InvalidArgument, "call: stale probe_seq");
            }
            has_probe_seq_  = true;
            last_probe_seq_ = signal.probe_seq;
            (void)bw_estimator_.onSample(NetworkProbeSample{
                .throughput_kbps = signal.estimated_kbps,
                .rtt_ms          = signal.rtt_ms,
                .loss_pct        = static_cast<double>(signal.loss_pct_x100) / 100.0,
                .timestamp_ms    = signal.timestamp_ms != 0 ? signal.timestamp_ms : now_ms,
            });
            return okStatus();

        case CallSignalType::Hangup:
            enterEnded(signal.reason, now_ms);
            return okStatus();

        case CallSignalType::Decline:
        case CallSignalType::Busy:
            if (state_ != CallState::OutgoingRinging && state_ != CallState::Connecting) {
                return makeError(ErrorCode::InvalidArgument, "call: Decline/Busy requires OutgoingRinging/Connecting state");
            }
            enterEnded(signal.reason, now_ms);
            return okStatus();

        case CallSignalType::Offer:
            break;
    }

    return makeError(ErrorCode::InvalidArgument, "call: unsupported signal type");
}

Status CallEngine::onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) {
    auto dec = decodeCallSignalPayload(env.payload);
    if (!dec.ok()) return dec.error();

    const Status st = onRemoteSignal(env.envelope.conversation_id, env.sender_user_fp,
                                     dec.value(), env.envelope.sent_at_ms);
    if (!st.ok()) return st;

    std::string ev = "call_";
    ev += callSignalTypeName(dec.value().type);
    ctx.emit("call.1", std::move(ev), env.envelope.conversation_id, callStateName(state_));
    return okStatus();
}

}  // namespace apchat::v2
