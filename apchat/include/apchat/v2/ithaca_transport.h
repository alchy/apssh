// @component apchat_transport_v2
// @purpose   Cisty adapter spojujici ChatServiceV2 s ithaca::ap::device::Device, ContactDirectoryBridge, GroupEdgesSync, anti-HoL watermarkem a UDP datagramy hovoru.
// @depends   core, net, ap_device, ap_transport, apchat_modules, apchat_protocol_v2, apchat_service_v2
// @thread    any
#pragma once

#include <apchat/v2/call.h>
#include <apchat/v2/frames.h>
#include <apchat/v2/service.h>
#include <ithaca/ap/device/device.h>
#include <ithaca/ap/transport/noise_datagram_link.h>
#include <ithaca/core/result.h>
#include <ithaca/net/punch.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace apchat::v2 {

inline constexpr size_t           kAntiHolBacklogWatermarkBytes = 65536;  // 64 KiB
inline constexpr std::string_view kApchatApplicationName        = "chat";
inline constexpr std::string_view kApchatDefaultRealm           = "apchat";
inline constexpr std::string_view kApchatKeychainServiceName    = "com.autumnpartials.apchat";

// Abstraktni proudova relace peera (v produkci 1:1 obalka nad ithaca::ap::device::Session,
// v unit testech umoznuje in-memory loopback simulaci s plnym automatickym pump vlaknem).
class PeerSessionStream {
public:
    virtual ~PeerSessionStream() = default;
    virtual ithaca::ap::control::Id16               sessionId() const noexcept = 0;
    virtual DeviceId                                peerDeviceId() const noexcept = 0;
    virtual std::optional<UserFp>                   peerAccountFp() const noexcept = 0;
    virtual Status                                  waitOpen(int timeout_ms) = 0;
    virtual Status                                  send(ByteView data) = 0;
    virtual ithaca::ap::device::Session::Received   receive(int timeout_ms) = 0;
    virtual size_t                                  sendBacklogBytes() const noexcept = 0;
    virtual void                                    close() = 0;
};

struct LoopbackTransportHooks {
    std::function<std::vector<ithaca::ap::device::Event>(int timeout_ms)> wait_events;
    std::function<Result<std::unique_ptr<PeerSessionStream>>(const DeviceId& peer_device_id,
                                                             std::string_view application,
                                                             int timeout_ms)> connect_to;
    std::function<Result<std::unique_ptr<PeerSessionStream>>(const ithaca::ap::control::Id16& session_id)>
        accept_incoming;
    std::function<Status(const ithaca::ap::control::Id16& session_id)> reject_incoming;
};

struct IthacaTransportConfig {
    std::string                                               profile_dir;
    std::string                                               default_realm{kApchatDefaultRealm};
    bool                                                      create_profile = true;
    bool                                                      log_to_profile = false;
    bool                                                      allow_software_keys_for_tests = false;
    bool                                                      require_service_key_pin       = true;
    bool                                                      allow_unverified_tofu         = false;
    ithaca::log::Logger*                                      logger                        = nullptr;
    ithaca::ap::transport::TransportOptions                   transport;
    ithaca::ap::transport::ReconnectPolicy                    reconnect{true, 1000, 30000, 0.2};
    std::string                                               primary_relay;
    std::optional<crypto::X25519PublicKey>                    primary_service_key;
    std::optional<ithaca::ap::transport::RelayEndpoint>       secondary_relay;
    std::optional<ithaca::ap::transport::RelayFailoverPolicy> failover_policy;
    size_t                                                    anti_hol_watermark_bytes = kAntiHolBacklogWatermarkBytes;
    int                                                       connect_timeout_ms       = 5000;
    std::optional<LoopbackTransportHooks>                     loopback_hooks;
};

// Produkci bezpecne otevreni/vytvoreni HW klicu zarizeni pres PlatformDeviceKeys (C-07).
// Software fallback je zakazan, pokud neni explicitne povolen `allow_software_keys_for_tests = true` pro headless testy.
Result<std::shared_ptr<crypto::DeviceKeys>> openProfileDeviceKeys(const std::string& profile_dir,
                                                                  bool allow_software_keys_for_tests = false);

// Legacy softwarovy helper (ponechan pouze pro headless testovaci fixtury a legacy CLI kompatibilitu).
Result<std::shared_ptr<crypto::DeviceKeys>> loadOrCreateProfileSoftwareDeviceKeys(const std::string& profile_dir);

class IthacaTransportAdapter {
public:
    static ithaca::ap::device::Device::Options buildDeviceOptions(const ChatServiceV2& service,
                                                                  const IthacaTransportConfig& config);

    static Result<std::unique_ptr<IthacaTransportAdapter>> open(ChatServiceV2& service,
                                                                IthacaTransportConfig config);
    ~IthacaTransportAdapter();

    IthacaTransportAdapter(const IthacaTransportAdapter&) = delete;
    IthacaTransportAdapter& operator=(const IthacaTransportAdapter&) = delete;

    // Synchronizuje skutecnou identitu uctu (user_id, account_fp, user_public_key, SignedDeviceList) z Device do ChatServiceV2 (H-02).
    Status syncSelfIdentityFromDevice();

    // Synchronizuje vsechna overena neblokovana zarizeni kontaktu z ChatStoreV2 do Device::setContactPeers().
    Status syncContactPeers();

    // Synchronizuje hrany skupiny (nebo vsech znamych skupin) do relay pres Device::syncGroupEdges(), je-li pripojeno.
    Status syncGroupEdges(const ConversationId& group_id);
    Status syncAllGroupEdges();

    // Nastavi primarni relay (je-li zadan), synchronizuje kontakty, spusti Device::connect() a background pump vlakno (C-01).
    Status connect();
    void   disconnect();

    // Usporadane kroky pro bezpecny wipeDevice() (H-04):
    Status stopAndCloseSessions();
    Status shredProfileDirectory();
    Status deleteTransportHardwareKeys();
    // Odpoji Device, skartuje slozku profilu a nakonec smaze HW klice.
    void   wipeProfileAndDisconnect();

    // Synchronni jeden krok event + session pumpy pro deterministicke unit testy (C-01).
    void   pumpOnce(int wait_events_ms = 0);
    size_t activePeerSessionCount() const;

    // Mobilni/sitova zmena: oznami ChatServiceV2 a ihned vyvola Device::reconnectNow().
    Status onNetworkChanged();

    // Aktualizace relay konfigurace a service key pinu za behu.
    Status configureGateway(std::string_view primary_relay,
                            std::optional<crypto::X25519PublicKey> primary_service_key = std::nullopt,
                            std::optional<ithaca::ap::transport::RelayEndpoint> secondary_relay = std::nullopt);

    // ---- Pozvanky kontaktu a sprava hran (propojeni ChatServiceV2 <-> Device::invite* / removeContact) ----
    Result<CreatedInvite>   createInvite(std::string_view display_name = {}, ByteView signed_device_list = {});
    Status                  cancelInvite(const InviteHandle& handle);
    Status                  fetchInvite(const InviteHandle& handle);
    Result<AcceptedInvite>  acceptInvite(std::string_view code, ByteView box_a = {},
                                         std::string_view display_name = {}, ByteView signed_device_list = {});
    Result<CompletedInvite> completeInvite(const InviteHandle& handle, ByteView box_b = {});
    Status                  rejectInvite(const InviteHandle& handle);
    Status                  removeContact(const UserFp& user_fp, std::string_view peer_user_id = {});

    // Nacte dostupna data z relace, slozi ramce pres FrameReaderV2 a preda je do ChatServiceV2::onPeerFrame().
    Status pumpSessionInbound(ithaca::ap::device::Session& session, FrameReaderV2& reader,
                              const crypto::P256PublicKey& peer_signing_pub, int timeout_ms = 0);

    // Odesle az `max_frames` odchozich ramcu z legacy nebo per-peer QoS fronty s anti-HoL watermarkem pro P3/P4.
    Result<size_t> pumpSessionOutbound(ithaca::ap::device::Session& session, uint64_t now_ms = 0,
                                       size_t max_frames = 64);
    Result<size_t> pumpSessionOutboundForPeer(ithaca::ap::device::Session& session,
                                              const DeviceId& peer_device_id,
                                              uint64_t now_ms = 0,
                                              size_t max_frames = 64);

    bool shouldAllowBulkSend(const ithaca::ap::device::Session& session) const noexcept {
        return session.sendBacklogBytes() < config_.anti_hol_watermark_bytes;
    }

    bool                              hasDevice() const noexcept { return device_ != nullptr; }
    ithaca::ap::device::Device&       device() noexcept { return *device_; }
    const ithaca::ap::device::Device& device() const noexcept { return *device_; }
    size_t                            antiHolWatermarkBytes() const noexcept { return config_.anti_hol_watermark_bytes; }

private:
    struct Runtime;

    IthacaTransportAdapter(ChatServiceV2& service, IthacaTransportConfig config,
                           std::unique_ptr<ithaca::ap::device::Device> device) noexcept;

    void startPumpWorkers();
    void stopPumpWorkers();

    ChatServiceV2&                              service_;
    IthacaTransportConfig                       config_;
    std::unique_ptr<ithaca::ap::device::Device> device_;
    std::unique_ptr<Runtime>                    rt_;
};

// Vytvori primy sifrovany UDP datagramovy kanal pro aktivni hovor (predava mediaKeyTx/mediaKeyRx z CallEngine
// primo do ithaca::ap::transport::createNoiseDatagramLink()).
Result<std::unique_ptr<ithaca::ap::transport::NoiseDatagramLink>> createCallDatagramLink(
    CallEngine& call_engine,
    std::shared_ptr<ithaca::net::UdpProbe> socket,
    ithaca::net::Endpoint peer,
    bool allow_loopback = false,
    bool allow_peer_migration = false);

}  // namespace apchat::v2
