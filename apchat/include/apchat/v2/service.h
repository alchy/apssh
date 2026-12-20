// @component apchat_service_v2
// @purpose   Single-Actor jadro apchat v2: deterministicke Core Worker vlakno, 5stupnova QoS fronta P0..P4, token-bucket + EWMA ETA, bez-deadlockovy wake callback a mobilni zivotni cyklus.
// @depends   core, crypto, apchat_protocol_v2, apchat_modules, apchat_store_v2
// @thread    any
#pragma once

#include <apchat/v2/call.h>
#include <apchat/v2/frames.h>
#include <apchat/v2/group_roster.h>
#include <apchat/v2/invite.h>
#include <apchat/v2/reminder.h>
#include <apchat/v2/scratchpad.h>
#include <apchat/v2/store.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/device_keys.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/x25519.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace apchat::v2 {

using namespace ::ithaca;

inline constexpr size_t   kMaxTextMessageBytesV2    = 8192;
inline constexpr uint64_t kDefaultBigBlobRateBps    = 512ull * 1024;   // 512 KiB/s
inline constexpr uint64_t kDefaultBigBlobBurstBytes = 256ull * 1024;   // 256 KiB
inline constexpr size_t   kMaxQosQueuedFrames       = 4096;

struct RelayEndpointConfig {
    std::string                            host;
    std::optional<crypto::X25519PublicKey> service_key;
    bool operator==(const RelayEndpointConfig&) const = default;
};

struct RelayFailoverConfig {
    int      failover_after_failures = 3;
    uint64_t primary_probe_ms        = 300000;
    bool operator==(const RelayFailoverConfig&) const = default;
};

struct ChatServiceV2Config {
    std::string                            store_dir;
    crypto::SecretBytes                    master_key;
    std::unique_ptr<crypto::DeviceKeys>    device_keys;         // zpetna kompatibilita (pouzije se, kdyz shared_device_keys == nullptr)
    std::shared_ptr<crypto::DeviceKeys>    shared_device_keys;  // preferovane sdilene klice s ithaca::ap::device::Device
    std::string                            self_user_id;
    UserFp                                 self_user_fp{};      // kdyz je same nuly, odvodi se z user_public_key / signingPublicKey
    std::optional<crypto::P256PublicKey>   self_user_public_key;
    crypto::SecretBytes                    self_user_private_key;  // volitelny 32 B P-256 skalar pro podpis SignedDeviceList
    std::vector<uint8_t>                   self_signed_device_list;
    StoreQuotaConfig                       quota{};
    std::string                            primary_relay;
    std::optional<crypto::X25519PublicKey> primary_service_key;
    std::optional<RelayEndpointConfig>     secondary_relay;
    RelayFailoverConfig                    failover_policy{};
    uint64_t                               big_blob_rate_bytes_per_sec = kDefaultBigBlobRateBps;
    uint64_t                               big_blob_burst_bytes        = kDefaultBigBlobBurstBytes;
    size_t                                 max_queued_events           = 4096;
};

struct AttachmentResult {
    StoredMessage  message;
    BlobMetaRecord blob;
};

struct CreatedInvite {
    std::string          code;          // 41 znaku Crockford Base32 (formatovany po 4 znacich)
    std::string          compact_code;  // 41 znaku Crockford Base32 bez pomlcek
    std::string          uri;           // kanonicke URI apchat://invite/v2/<41-znaku>
    InviteHandle         handle{};      // 8 B
    std::vector<uint8_t> box_a;         // sifrovany AEAD box_a
};

struct VerifiedInvite {
    InviteHandle                     handle{};
    std::optional<InviteBundle>      bundle;
    std::optional<UserFp>            peer_user_fp;
    std::optional<SafetyCode>        safety_code;
    std::string                      safety_code_formatted;
    std::vector<ContactDeviceRecord> peer_devices;
};

struct AcceptedInvite {
    InviteHandle                     handle{};
    std::vector<uint8_t>             box_b;
    UserFp                           peer_user_fp{};
    SafetyCode                       safety_code{};
    std::string                      safety_code_formatted;
    std::string                      peer_name;
    std::vector<ContactDeviceRecord> peer_devices;
};

struct CompletedInvite {
    InviteHandle                     handle{};
    ContactRecord                    contact;
    std::vector<ContactDeviceRecord> peer_devices;
    SafetyCode                       safety_code{};
    std::string                      safety_code_formatted;
};

struct CallStateSnapshot {
    CallState             state                  = CallState::Idle;
    std::optional<CallId> call_id;
    ConversationId        conv_id{};
    std::optional<UserFp> expected_peer_fp;
    AudioProfile          audio_profile          = AudioProfile::VoiceOpus;
    bool                  video_enabled          = false;
    bool                  relay_fallback_allowed = true;
    bool                  has_media_keys         = false;
    CallMediaDecision     decision;
};

struct BlobTransferProgress {
    BlobId   blob_id{};
    uint64_t bytes_done         = 0;
    uint64_t total_bytes        = 0;
    double   ewma_bytes_per_sec = 0.0;
    uint64_t eta_ms             = 0;
    bool     is_big             = false;
    bool operator==(const BlobTransferProgress&) const = default;
};

struct OutboundFrameItem {
    QosPriority          priority = QosPriority::P1;
    FrameV2              frame;
    std::vector<uint8_t> encoded_wire;  // 2 B BE delka + CBOR telo
    bool                 blob_is_big    = false;
    uint64_t             enqueued_at_ms = 0;
};

// ---- Udalosti vyzarovane ze Single-Actor jadra ----

struct MessageAddedEvent {
    StoredMessage message;
    bool          own = true;
};

struct ConversationUpdatedEvent {
    ConversationId conv_id{};
};

struct PresenceChangedEvent {
    PresenceStateV2 state = PresenceStateV2::Available;
    std::string     note;
    uint64_t        changed_at_ms = 0;
};

struct ContactUpdatedEvent {
    UserFp user_fp{};
};

struct ScratchpadUpdatedEvent {
    ConversationId conv_id{};
    PadId          pad_id{};
    LamportVersion version;
    bool           conflict_detected = false;
};

struct GroupUpdatedEvent {
    ConversationId group_id{};
    uint64_t       version = 0;
};

struct BlobProgressEvent {
    BlobTransferProgress progress;
};

struct LifecycleChangedEvent {
    std::string state;      // "foreground" | "background" | "network_changed" | "push_wake" | "push_unregister" | "device_wiped"
    uint32_t    budget_ms = 0;
};

struct InviteUpdatedEvent {
    InviteHandle          handle{};
    std::string           state;    // "created" | "fetched" | "accepted" | "completed" | "cancelled" | "rejected" | "failed"
    std::optional<UserFp> peer_user_fp;
    std::string           peer_name;
    std::string           safety_code_formatted;
    std::string           uri;
    std::string           error;
    std::vector<uint8_t>  box_a;
    std::vector<uint8_t>  box_b;
};

struct GatewayChangedEvent {
    bool        connected            = false;
    std::string gateway_state;       // "disconnected" | "connecting" | "connected_primary" | "connected_secondary" | "pin_mismatch" | "dns_pin_missing" | "throttled"
    bool        primary_pin_mismatch = false;
    std::string pin_source;          // "unset" | "manual" | "dns_txt" | "tofu_unverified"
    std::string active_relay;
    std::string user_id;
    std::string error;
    int64_t     retry_after_sec      = 0;
};

struct RegistrationUpdatedEvent {
    std::string state;        // "totp_required" | "completed" | "device_add_completed" | "devices_updated" | "failed"
    std::string user_id;
    std::string totp_secret;
    std::string totp_uri;
    std::string error;
};

struct PairRequestEvent {
    std::string kind;          // "pairing_code_ready" | "approval_requested" | "totp_required"
    std::string pairing_code;
    DeviceId    new_device_id{};
    std::string device_name;
};

struct DeliveryUpdatedEvent {
    ConversationId conv_id{};
    DeviceId       peer_device_id{};
    DeviceId       origin_device_id{};
    StreamId       stream{};
    uint64_t       have_seq   = 0;
    uint64_t       read_seq   = 0;
    uint64_t       read_at_ms = 0;
};

struct BlobReadyEvent {
    ConversationId conv_id{};
    BlobId         blob_id{};
    uint64_t       size_bytes = 0;
    std::string    mime;
    std::string    filename;
};

struct ReminderUpdatedEvent {
    ConversationId conv_id{};
    ReminderRecord reminder;
};

struct SecurityAlertEvent {
    std::string             subcode;
    std::string             message;
    std::optional<DeviceId> peer_device_id;
};

using ServiceEventV2 = std::variant<
    MessageAddedEvent,
    ConversationUpdatedEvent,
    PresenceChangedEvent,
    ContactUpdatedEvent,
    ScratchpadUpdatedEvent,
    GroupUpdatedEvent,
    BlobProgressEvent,
    LifecycleChangedEvent,
    InviteUpdatedEvent,
    GatewayChangedEvent,
    RegistrationUpdatedEvent,
    PairRequestEvent,
    DeliveryUpdatedEvent,
    BlobReadyEvent,
    ReminderUpdatedEvent,
    SecurityAlertEvent>;

const char* serviceEventV2Name(const ServiceEventV2& ev) noexcept;

// Single-Actor sluzba apchat v2.
// Veskerou praci s ChatStoreV2, BlobStoreV2, ScratchpadEngine, GroupRosterKeeper a QoS planovacem
// provadi jedine Core Worker vlakno. Verejne metody jsou thread-safe (Single Gate).
class ChatServiceV2 {
public:
    using WakeCallback = std::function<void()>;

    static Result<std::unique_ptr<ChatServiceV2>> open(ChatServiceV2Config config);
    ~ChatServiceV2();

    ChatServiceV2(const ChatServiceV2&) = delete;
    ChatServiceV2& operator=(const ChatServiceV2&) = delete;

    // Zivotni cyklus sluzby.
    Status start();
    Status close();
    // Bezpecny wipe zarizeni: odpoji transport, emituje signal pro push unregister,
    // kryptograficky skartuje AeadVfs a BlobStoreV2 a vynuluje citlive buffery v RAM.
    Status wipeDevice();
    bool   isClosed() const noexcept;
    bool   isStoreOpen();

    // Callbacky pro propojeni transportni vrstvy (IthacaTransportAdapter) bez cyklicke zavislosti.
    void setContactPeersSyncCallback(std::function<void()> cb);
    void setGroupEdgesSyncCallback(std::function<void(const ConversationId&)> cb);
    void setOutboundReadyCallback(std::function<void()> cb);
    void setTransportDisconnectCallback(std::function<void()> cb);
    void setTransportWipeCallback(std::function<void()> cb);
    void setOrderedWipeCallbacks(std::function<Status()> stop_transport_cb,
                                 std::function<Status()> shred_profile_cb,
                                 std::function<Status()> delete_transport_keys_cb);
    void setSecretStoreDeleteCallback(std::function<Status()> delete_secret_cb);
    void setLiveTransportAttached(bool attached);

    // Nastaveni skutecne identity uctu (user_id + account_fp + user_public_key + SignedDeviceList) z Device/profilu.
    Status setSelfIdentity(const crypto::P256PublicKey& user_public_key,
                           std::vector<uint8_t> signed_device_list);
    Status setSelfAccountIdentity(std::string_view user_id,
                                  const UserFp& account_fp,
                                  const std::optional<crypto::P256PublicKey>& user_public_key = std::nullopt,
                                  std::vector<uint8_t> signed_device_list = {});
    Status setRelayConfig(std::string_view primary_relay,
                          std::optional<crypto::X25519PublicKey> primary_service_key = std::nullopt,
                          std::optional<RelayEndpointConfig> secondary_relay = std::nullopt);

    // Bez-deadlockovy udalostni model (nulovy polling).
    // Wake callback se vzdy vola MIMO vsechny interni zamky.
    void                        setWakeCallback(WakeCallback cb);
    void                        emitExternalEvent(ServiceEventV2 ev);
    std::vector<ServiceEventV2> drainEvents();
    std::vector<ServiceEventV2> waitEvents(int timeout_ms);
    uint64_t                    droppedEvents() const noexcept;

    // Mobilni zivotni cyklus (iOS 0xdead10cc prevence + sit + push probuzeni).
    Status onForeground();
    Status onBackground();
    Status onNetworkChanged();
    Status onPushWake(uint32_t budget_ms);

    // Identita a konfigurace site.
    DeviceId                                            deviceId() const noexcept;
    UserFp                                              selfUserFp() const noexcept;
    std::string                                         selfUserId() const;
    std::optional<crypto::P256PublicKey>                selfUserPublicKey() const;
    std::vector<uint8_t>                                selfSignedDeviceList() const;
    std::vector<std::pair<DeviceId, crypto::P256PublicKey>> ownAccountDevices() const;
    std::shared_ptr<crypto::DeviceKeys>                 sharedDeviceKeys() const noexcept;
    std::string                                         primaryRelay() const;
    std::optional<crypto::X25519PublicKey>              primaryServiceKey() const;
    std::optional<RelayEndpointConfig>                  secondaryRelay() const;
    RelayFailoverConfig                                 failoverPolicy() const noexcept;

    // ---- Domenove operace (Single Gate na Core Worker vlakne) ----
    Result<StoredMessage>    sendText(const ConversationId& conv_id, std::string_view text);
    Result<AttachmentResult> importAndSendAttachment(const ConversationId& conv_id, ByteView data,
                                                     std::string_view mime_hint, std::string_view filename,
                                                     std::string_view caption);
    Result<AttachmentResult> importAndSendAttachmentFd(const ConversationId& conv_id, int fd,
                                                       std::string_view mime_hint, std::string_view filename,
                                                       std::string_view caption);
    Result<AttachmentResult> importAndSendAttachmentHandle(const ConversationId& conv_id, void* win32_handle,
                                                           std::string_view mime_hint, std::string_view filename,
                                                           std::string_view caption);

    // Zero-copy random-access desifrovani prilohy bez plaintextu na disku.
    Result<bool>   hasBlob(const BlobId& blob_id);
    Result<size_t> readBlobAt(const BlobId& blob_id, uint64_t offset, std::span<uint8_t> out);

    // Historie a konverzace.
    Result<HistoryPageResult>               historyPage(const ConversationId& conv_id, size_t limit,
                                                        std::optional<MessageCursor> before_cursor = std::nullopt);
    Result<std::vector<ConversationRecord>> conversations(bool include_archived = false);
    Status                                  markRead(const ConversationId& conv_id);
    Status                                  setConversationMutedUntil(const ConversationId& conv_id,
                                                                      uint64_t muted_until_ms);
    Result<uint64_t>                        getConversationMutedUntil(const ConversationId& conv_id);

    // Perzistovane nastaveni aplikace (is_invisible/is_sleep se aplikuje uz v open() pred prvnim connectem).
    Result<AppSettingsRecord>               loadAppSettings();
    Status                                  saveAppSettings(const AppSettingsRecord& settings);

    // Pritomnost (vcetne Sleep), kontakty, per-contact viditelnost a vlastni atributy.
    Status                                 setMyPresence(PresenceStateV2 state, std::string_view note);
    PresenceFrameV2                        myPresence();
    Status                                 upsertContact(const ContactRecord& contact);
    Status                                 upsertContactUntrusted(const ContactRecord& contact);
    Status                                 verifyContactSafetyCode(const UserFp& user_fp,
                                                                   std::string_view expected_safety_code = {});
    Result<std::vector<ContactRecord>>     listContacts();
    Status                                 setContactVisibility(const UserFp& user_fp, bool visible);
    Status                                 blockContact(const UserFp& user_fp, bool blocked);
    Status                                 deleteContact(const UserFp& user_fp);
    Status                                 defineCustomAttr(const ContactAttrDef& def);
    Result<std::vector<ContactAttrDef>>    listCustomAttrDefs();
    Status                                 setContactCustomAttr(const UserFp& user_fp, std::string_view attr_key,
                                                                std::string_view value);
    Result<std::vector<ContactAttrValue>>    getContactCustomAttrs(const UserFp& user_fp);
    Status                                   setContactDevices(const UserFp& user_fp,
                                                               std::vector<ContactDeviceRecord> devices);
    Result<std::vector<ContactDeviceRecord>> listAllContactDevices();
    Result<std::vector<PeerHaveRecord>>      listPeerHave(const ConversationId& conv_id);

    // Scratch-pady (Commit hranice slov + revize v ChatStoreV2).
    Result<ScratchpadRecord>                      commitScratchpadWord(const ConversationId& conv_id,
                                                                       const PadId& pad_id, std::string_view title,
                                                                       std::string_view body);
    Result<std::vector<ScratchpadRecord>>         listScratchpads(const ConversationId& conv_id);
    Result<std::vector<ScratchpadRevisionRecord>> listScratchpadRevisions(const ConversationId& conv_id,
                                                                          const PadId& pad_id);

    // Skupiny (max 32 clenu, podepsane rostery).
    Result<GroupRosterPayload>              createGroup(std::string_view name,
                                                        std::vector<GroupMember> initial_members);
    Status                                  applyGroupRoster(const GroupRosterPayload& roster);
    Result<std::vector<GroupRosterPayload>> listGroups();

    // Pripominky / budiky (ReminderEngine, reminder.1).
    Result<ReminderRecord>          offerReminder(const ConversationId& conv_id, uint64_t fire_at_ms,
                                                  std::string_view text, uint8_t repeat_weekdays_mask = 0,
                                                  std::optional<ReminderId> reminder_id = std::nullopt,
                                                  uint64_t now_ms = 0);
    Result<ReminderRecord>          applyReminderOp(const ConversationId& conv_id, const ReminderId& reminder_id,
                                                    ReminderOp op, uint64_t now_ms = 0);
    Status                          snoozeReminder(const ReminderId& reminder_id, uint64_t now_ms = 0,
                                                   uint64_t snooze_ms = kDefaultReminderSnoozeMs,
                                                   std::optional<ConversationId> conv_id = std::nullopt);
    size_t                          tickReminders(uint64_t now_ms = 0);
    std::vector<ReminderRecord>     listReminders(std::optional<ConversationId> conv_id = std::nullopt);
    std::optional<ReminderRecord>   nextActiveReminder(std::optional<ConversationId> conv_id = std::nullopt);

    // QR pozvanky (41zn. Crockford Base32 + box_a/box_b + striktni overeni SignedDeviceList) a kod bezpecnosti.
    Result<CreatedInvite>           createInvite(std::string_view display_name = {},
                                                 ByteView signed_device_list = {});
    Result<VerifiedInvite>          parseInvite(std::string_view code, ByteView box_a = {},
                                                std::optional<UserFp> peer_user_fp = std::nullopt);
    Result<AcceptedInvite>          acceptInvite(std::string_view code, ByteView box_a,
                                                 std::string_view display_name = {},
                                                 ByteView signed_device_list = {});
    Result<VerifiedInvite>          openInviteBoxB(const InviteHandle& handle, ByteView box_b);
    Result<CompletedInvite>         completeInvite(const InviteHandle& handle, ByteView box_b = {});
    Status                          cancelInvite(const InviteHandle& handle);
    Status                          rejectInvite(const InviteHandle& handle);
    Status                          removeContact(const UserFp& user_fp);

    // Pristup k ChatStoreV2 a BlobStoreV2 pro migraci (vola se uvnitr workeru pres pomocne metody).
    Status                          withStoresForMigration(
                                        std::function<Status(ChatStoreV2&, BlobStoreV2&)> fn,
                                        bool rehydrate_after = false);

    // Hovory (CallEngine, call.1).
    Result<CallSignalPayload>       startCall(const ConversationId& conv_id,
                                              AudioProfile profile = AudioProfile::VoiceOpus,
                                              bool video_enabled = false, bool relay_fallback_allowed = true,
                                              uint8_t music_channels = 1,
                                              std::optional<CallId> call_id = std::nullopt,
                                              std::optional<UserFp> expected_peer_fp = std::nullopt);
    Result<CallSignalPayload>       acceptCall(const CallId& call_id,
                                               AudioProfile accepted_profile = AudioProfile::VoiceOpus,
                                               bool video_enabled = false, uint8_t music_channels = 1);
    Result<CallSignalPayload>       changeCallMode(const CallId& call_id, AudioProfile profile,
                                                   bool video_enabled, uint8_t music_channels = 1);
    Result<CallSignalPayload>       hangupCall(const CallId& call_id, std::string_view reason = {});
    CallStateSnapshot               callState();

    // ---- InboundDispatcher (Single Gate ze sitove vrstvy) ----
    Status onPeerConnected(const DeviceId& peer_device, const std::optional<UserFp>& peer_account_fp);
    Status onLivePeerSessionOpened(const DeviceId& peer_device, const std::optional<UserFp>& peer_account_fp);
    Status onPeerFrame(const DeviceId& peer_device, const std::optional<UserFp>& peer_account_fp,
                       const FrameV2& frame, const std::array<uint8_t, 65>& peer_signing_pub);
    void   onPeerDisconnected(const DeviceId& peer_device);

    // ---- 5stupnova QoS fronta (P0..P4) + per-peer adresovani (M-05) + token-bucket pro big + EWMA ETA ----
    Status                              enqueueOutboundFrame(FrameV2 frame, bool blob_is_big = false);
    Status                              enqueueOutboundFrameForPeer(const DeviceId& peer_device,
                                                                    FrameV2 frame, bool blob_is_big = false);
    std::optional<OutboundFrameItem>    takeNextOutboundFrame(uint64_t now_ms = 0, bool allow_bulk = true);
    std::optional<OutboundFrameItem>    takeNextOutboundFrameForPeer(const DeviceId& peer_device,
                                                                     uint64_t now_ms = 0,
                                                                     bool allow_bulk = true);
    std::vector<DeviceId>               peersWithPendingOutbound();
    size_t                              outboundQueueSize();
    size_t                              outboundQueueSizeForPeer(const DeviceId& peer_device);
    std::optional<BlobTransferProgress> blobProgress(const BlobId& blob_id);

    // Testovaci hook pro overeni exception bariery na worker vlakne (M-06).
    Status                              debugRunTaskForTesting(std::function<Status()> fn);

private:
    struct Impl;
    explicit ChatServiceV2(std::unique_ptr<Impl> impl) noexcept;

    std::unique_ptr<Impl> impl_;
};

}  // namespace apchat::v2
