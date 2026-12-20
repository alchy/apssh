// @component apchat_modules
// @purpose   Sans-I/O CallModule (call.1): stavovy automat hovoru, audio profily vc. 48 kHz PCM, EWMA odhad pasma s hysterezi, NAL fragmentace <= 1160 B a porty kodeku/platformy.
// @depends   core, crypto, ap_codec, apchat_protocol_v2
// @thread    any
#pragma once

#include <apchat/v2/frames.h>
#include <apchat/v2/module.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

using MediaSalt = std::array<uint8_t, 32>;

inline constexpr size_t   kMediaSaltBytes               = 32;
inline constexpr size_t   kMediaKeyBytes                = 32;
inline constexpr size_t   kMaxCallReasonBytes           = 64;
inline constexpr size_t   kMaxMediaDatagramBytes        = 1160;
inline constexpr size_t   kNalHeaderBytes               = 12;
inline constexpr size_t   kMaxNalPayloadPerDatagram     = kMaxMediaDatagramBytes - kNalHeaderBytes;
inline constexpr size_t   kMaxNalFragments              = 1024;
inline constexpr uint32_t kBandwidthVoiceVideo360pKbps  = 250;
inline constexpr uint32_t kBandwidthVoiceVideo720pKbps  = 900;
inline constexpr uint32_t kBandwidthMusicPcmMonoKbps    = 850;
inline constexpr uint32_t kBandwidthMusicPcmStereoKbps  = 1650;
inline constexpr uint64_t kDefaultUpgradeHoldMs         = 3000;
inline constexpr double   kDefaultLossDowngradePct      = 5.0;
inline constexpr double   kDefaultEwmaAlpha             = 0.25;

// ---- Stavy hovoru, audio/video profily a typy signalizace ----

enum class CallState : uint8_t {
    Idle,
    OutgoingRinging,
    IncomingRinging,
    Connecting,
    Active,
    Ended,
};

enum class AudioProfile : uint8_t {
    VoiceOpus,      // Opus 24-48 kbps, 48 kHz, 20 ms ramce, FEC + DTX, hlasova optimalizace
    MusicOpusHq,    // Opus 128-192 kbps fullband 20 Hz-20 kHz bez voice-bandpass filtru, bez DTX
    MusicPcm48k,    // Hudebni rezim bez komprese: 48 kHz 16-bit PCM mono/stereo, 5-10 ms ramce
};

enum class VideoResolution : uint8_t {
    Off,
    Video360p,
    Video720p,
};

enum class CallSignalType : uint8_t {
    Offer,
    Answer,
    ModeChange,
    ProbeAck,
    Hangup,
    Decline,
    Busy,
};

const char*                    callStateName(CallState state) noexcept;
std::optional<CallState>       parseCallState(std::string_view name) noexcept;
const char*                    audioProfileName(AudioProfile profile) noexcept;
std::optional<AudioProfile>    parseAudioProfile(std::string_view name) noexcept;
const char*                    videoResolutionName(VideoResolution res) noexcept;
std::optional<VideoResolution> parseVideoResolution(std::string_view name) noexcept;
const char*                    callSignalTypeName(CallSignalType type) noexcept;
std::optional<CallSignalType>  parseCallSignalType(std::string_view name) noexcept;

// Parametry jednotlivych audio profilu.
struct AudioProfileSpec {
    AudioProfile profile              = AudioProfile::VoiceOpus;
    uint32_t     sample_rate_hz       = 48000;
    uint8_t      channels             = 1;
    uint16_t     frame_duration_ms    = 20;
    uint32_t     target_bitrate_kbps  = 32;
    bool         fec_enabled          = true;
    bool         dtx_enabled          = true;
    bool         voice_bandpass_filter = true;
    bool         uncompressed_pcm     = false;
    bool operator==(const AudioProfileSpec&) const = default;
};

AudioProfileSpec audioProfileSpec(AudioProfile profile, uint8_t channels = 1) noexcept;

// ---- Autentizovane signalizacni ramce pro `call.1` ----

struct CallSignalPayload {
    CallSignalType type                   = CallSignalType::Offer;
    CallId         call_id{};
    AudioProfile   audio_profile          = AudioProfile::VoiceOpus;  // Offer, Answer (accepted_profile), ModeChange
    bool           video_enabled          = false;                    // Offer, Answer, ModeChange
    bool           relay_fallback_allowed = true;                     // Offer
    MediaSalt      media_salt{};                                      // Offer, Answer (32 B pro 0-RTT klice)
    uint32_t       rtt_ms                 = 0;                        // ProbeAck
    uint16_t       loss_pct_x100          = 0;                        // ProbeAck (0..10000 = 0.00%..100.00%)
    uint32_t       estimated_kbps         = 0;                        // ProbeAck
    uint64_t       probe_seq              = 0;                        // ProbeAck
    uint64_t       timestamp_ms           = 0;                        // ProbeAck
    std::string    reason;                                            // Hangup, Decline, Busy (0..64 B)

    bool operator==(const CallSignalPayload&) const = default;
};

// Prisne deterministicke CBOR kodovani/dekodovani signalizace `call.1`.
Result<codec::CborValue> encodeCallSignalPayload(const CallSignalPayload& payload);
Result<CallSignalPayload> decodeCallSignalPayload(const codec::CborValue& payload);

// ---- Ciste porty kodeku a platformy (platform-agnostic) ----

class AudioCodecPort {
public:
    virtual ~AudioCodecPort() = default;

    virtual AudioProfile                 profile() const noexcept = 0;
    virtual uint32_t                     sampleRateHz() const noexcept = 0;
    virtual uint8_t                      channels() const noexcept = 0;
    virtual Status                       configure(const AudioProfileSpec& spec) = 0;
    virtual Result<std::vector<uint8_t>> encode(std::span<const int16_t> pcm_samples) = 0;
    virtual Result<std::vector<int16_t>> decode(ByteView encoded_frame) = 0;
};

// Vestaveny bezztratovy PCM pass-through kodek (48 kHz, 16-bit LE, mono/stereo, 5-10 ms ramce <= 1160 B).
// Funguje okamzite bez externich zavislosti.
class PcmPassThroughCodec final : public AudioCodecPort {
public:
    explicit PcmPassThroughCodec(uint8_t channels = 1, uint16_t frame_duration_ms = 0);

    AudioProfile                 profile() const noexcept override { return AudioProfile::MusicPcm48k; }
    uint32_t                     sampleRateHz() const noexcept override { return spec_.sample_rate_hz; }
    uint8_t                      channels() const noexcept override { return spec_.channels; }
    uint16_t                     frameDurationMs() const noexcept { return spec_.frame_duration_ms; }
    size_t                       expectedSamplesPerFrame() const noexcept;
    Status                       configure(const AudioProfileSpec& spec) override;
    Result<std::vector<uint8_t>> encode(std::span<const int16_t> pcm_samples) override;
    Result<std::vector<int16_t>> decode(ByteView encoded_frame) override;

private:
    AudioProfileSpec spec_;
};

struct VideoFrame {
    uint32_t             width        = 0;
    uint32_t             height       = 0;
    uint64_t             timestamp_us = 0;
    bool                 keyframe     = false;
    std::vector<uint8_t> data;
    bool operator==(const VideoFrame&) const = default;
};

class VideoCodecPort {
public:
    virtual ~VideoCodecPort() = default;

    virtual Status                       configure(VideoResolution resolution, uint32_t bitrate_kbps, uint8_t fps) = 0;
    virtual Result<std::vector<uint8_t>> encodeFrame(const VideoFrame& raw_frame) = 0;
    virtual Result<VideoFrame>           decodeNal(ByteView nal_unit) = 0;
    virtual void                         requestKeyframe() = 0;
};

// Platformni hooky pro CallKit (iOS) / Android Telecom / desktop UI.
class PlatformCallPort {
public:
    virtual ~PlatformCallPort() = default;

    virtual void onIncomingCall(const CallId& call_id, const ConversationId& conv_id,
                                AudioProfile profile, bool video_enabled) = 0;
    virtual void onOutgoingCallStarted(const CallId& call_id, const ConversationId& conv_id) = 0;
    virtual void onCallConnected(const CallId& call_id) = 0;
    virtual void onCallModeChanged(const CallId& call_id, AudioProfile profile, bool video_enabled) = 0;
    virtual void onCallEnded(const CallId& call_id, std::string_view reason) = 0;
};

// ---- EWMA odhad dostupneho pasma s hysterezi ----

struct NetworkProbeSample {
    uint32_t throughput_kbps = 0;
    uint32_t rtt_ms          = 0;
    double   loss_pct        = 0.0;   // 0.0..100.0
    uint64_t timestamp_ms    = 0;
};

struct CallMediaDecision {
    AudioProfile    audio_profile         = AudioProfile::VoiceOpus;
    VideoResolution video_resolution      = VideoResolution::Off;
    bool            music_fallback_notice = false;
    std::string     notice;
    bool operator==(const CallMediaDecision&) const = default;
};

struct BandwidthEstimatorConfig {
    double   ewma_alpha                 = kDefaultEwmaAlpha;
    uint64_t upgrade_hold_ms            = kDefaultUpgradeHoldMs;
    double   loss_downgrade_threshold   = kDefaultLossDowngradePct;
};

class BandwidthEstimator {
public:
    explicit BandwidthEstimator(BandwidthEstimatorConfig cfg = {});

    void              reset() noexcept;
    void              setVideoRequested(bool enabled) noexcept;
    void              setMusicMode(bool enabled, uint8_t channels = 1) noexcept;
    CallMediaDecision onSample(const NetworkProbeSample& sample);
    CallMediaDecision currentDecision() const;

    bool   hasSamples() const noexcept { return initialized_; }
    double ewmaThroughputKbps() const noexcept { return ewma_kbps_; }
    double ewmaRttMs() const noexcept { return ewma_rtt_ms_; }
    double ewmaLossPct() const noexcept { return ewma_loss_pct_; }
    bool   isMusicMode() const noexcept { return music_mode_; }
    bool   isVideoRequested() const noexcept { return video_requested_; }

private:
    enum class Tier : uint8_t {
        VoiceOnly = 0,
        VoiceVideo360p = 1,
        VoiceVideo720p = 2,
        MusicOpusHq = 3,
        MusicPcm48k = 4,
    };

    Tier              targetTierForCurrentMetrics() const noexcept;
    CallMediaDecision decisionForTier(Tier tier) const;

    BandwidthEstimatorConfig cfg_;
    bool                     initialized_     = false;
    double                   ewma_kbps_       = 0.0;
    double                   ewma_rtt_ms_     = 0.0;
    double                   ewma_loss_pct_   = 0.0;
    bool                     video_requested_ = false;
    bool                     music_mode_      = false;
    uint8_t                  music_channels_  = 1;
    Tier                     current_tier_    = Tier::VoiceOnly;
    std::optional<Tier>      pending_upgrade_tier_;
    uint64_t                 upgrade_since_ms_ = 0;
};

// ---- Video NAL paketizace / fragmentace <= 1160 B + reassembly + PLI ----

class NalPacketizer {
public:
    static Result<std::vector<std::vector<uint8_t>>> fragment(
        uint32_t frame_id,
        ByteView nal_unit,
        bool     keyframe,
        size_t   max_datagram_bytes = kMaxMediaDatagramBytes);
};

struct NalReassembleResult {
    std::optional<std::vector<uint8_t>> complete_nal;
    uint32_t                            frame_id             = 0;
    bool                                keyframe             = false;
    bool                                packet_loss_detected = false;
    bool                                pli_requested        = false;
};

class NalReassembler {
public:
    explicit NalReassembler(VideoCodecPort* video_codec = nullptr) noexcept;

    void                         reset() noexcept;
    Result<NalReassembleResult>  onDatagram(ByteView datagram);
    uint64_t                     pliCount() const noexcept { return pli_count_; }

private:
    void triggerPli(NalReassembleResult& out);

    VideoCodecPort*                   video_codec_ = nullptr;
    bool                              has_active_frame_ = false;
    uint32_t                          active_frame_id_  = 0;
    uint16_t                          expected_frags_   = 0;
    bool                              active_keyframe_  = false;
    std::vector<std::vector<uint8_t>> fragments_;
    std::vector<uint8_t>              received_mask_;
    uint16_t                          received_count_   = 0;
    bool                              has_completed_    = false;
    uint32_t                          last_completed_frame_id_ = 0;
    uint64_t                          pli_count_        = 0;
};

// ---- 100 % sans-I/O CallEngine (`call.1`) ----

class CallEngine final : public IChatModule {
public:
    explicit CallEngine(PlatformCallPort* platform_port = nullptr);
    ~CallEngine() override;

    CallEngine(const CallEngine&) = delete;
    CallEngine& operator=(const CallEngine&) = delete;

    std::string_view capability() const noexcept override { return "call.1"; }
    bool             handlesKind(std::string_view kind) const noexcept override { return kind == "call.1"; }
    Status           onEnvelope(const VerifiedEnvelope& env, ModuleContext& ctx) override;

    void setPlatformPort(PlatformCallPort* port) noexcept { platform_port_ = port; }

    // Lokalni akce volajiciho / prijemce.
    Result<CallSignalPayload> startOutgoingCall(const ConversationId&       conv_id,
                                                const CallId&               call_id,
                                                AudioProfile                profile,
                                                bool                        video_enabled,
                                                bool                        relay_fallback_allowed,
                                                const MediaSalt&            local_salt,
                                                uint64_t                    now_ms,
                                                uint8_t                     music_channels = 1,
                                                const std::optional<UserFp>& expected_peer_fp = std::nullopt);

    Result<CallSignalPayload> acceptIncomingCall(const CallId&    call_id,
                                                 AudioProfile     accepted_profile,
                                                 bool             video_enabled,
                                                 const MediaSalt& local_salt,
                                                 uint64_t         now_ms,
                                                 uint8_t          music_channels = 1);

    Result<CallSignalPayload> declineIncomingCall(const CallId& call_id,
                                                  std::string   reason,
                                                  uint64_t      now_ms);

    Status                    markConnected(const CallId& call_id, uint64_t now_ms);

    Result<CallSignalPayload> changeMode(const CallId& call_id,
                                         AudioProfile  profile,
                                         bool          video_enabled,
                                         uint64_t      now_ms,
                                         uint8_t       music_channels = 1);

    Result<CallSignalPayload> hangup(const CallId& call_id,
                                     std::string   reason,
                                     uint64_t      now_ms);

    Status                    resetToIdle();

    // Zpracovani prichoziho autentizovaneho signalizacniho ramce.
    Status onRemoteSignal(const ConversationId&    conv_id,
                          const UserFp&            sender_user_fp,
                          const CallSignalPayload& signal,
                          uint64_t                 now_ms);

    // Stav a inspekce.
    CallState                 state() const noexcept { return state_; }
    std::optional<CallId>     activeCallId() const noexcept;
    ConversationId            activeConversationId() const noexcept { return active_conv_id_; }
    std::optional<UserFp>     expectedPeerFp() const noexcept {
        for (uint8_t b : peer_user_fp_) {
            if (b != 0) return peer_user_fp_;
        }
        return std::nullopt;
    }
    AudioProfile              activeAudioProfile() const noexcept { return audio_profile_; }
    bool                      videoEnabled() const noexcept { return video_enabled_; }
    bool                      relayFallbackAllowed() const noexcept { return relay_fallback_allowed_; }
    bool                      hasMediaKeys() const noexcept { return !media_key_tx_.empty() && !media_key_rx_.empty(); }
    ByteView                  mediaKeyTx() const noexcept { return media_key_tx_.view(); }
    ByteView                  mediaKeyRx() const noexcept { return media_key_rx_.view(); }
    const MediaSalt&          localSaltForTest() const noexcept { return local_salt_; }
    const MediaSalt&          remoteSaltForTest() const noexcept { return remote_salt_; }
    const BandwidthEstimator& bandwidthEstimator() const noexcept { return bw_estimator_; }
    BandwidthEstimator&       bandwidthEstimator() noexcept { return bw_estimator_; }
    CallMediaDecision         lastDecision() const { return bw_estimator_.currentDecision(); }

private:
    Status deriveMediaKeys(bool is_initiator);
    void   wipeSecrets() noexcept;
    void   enterEnded(std::string_view reason, uint64_t now_ms) noexcept;

    PlatformCallPort*   platform_port_          = nullptr;
    CallState           state_                  = CallState::Idle;
    bool                is_initiator_           = false;
    CallId              active_call_id_{};
    ConversationId      active_conv_id_{};
    UserFp              peer_user_fp_{};
    AudioProfile        audio_profile_          = AudioProfile::VoiceOpus;
    uint8_t             music_channels_         = 1;
    bool                video_enabled_          = false;
    bool                relay_fallback_allowed_ = true;
    uint64_t            state_updated_at_ms_    = 0;
    bool                has_probe_seq_          = false;
    uint64_t            last_probe_seq_         = 0;
    MediaSalt           local_salt_{};
    MediaSalt           remote_salt_{};
    crypto::SecretBytes media_key_tx_;
    crypto::SecretBytes media_key_rx_;
    BandwidthEstimator  bw_estimator_;
};

}  // namespace apchat::v2
