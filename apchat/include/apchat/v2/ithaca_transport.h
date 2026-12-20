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
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace apchat::v2 {

inline constexpr size_t           kAntiHolBacklogWatermarkBytes = 65536;  // 64 KiB
inline constexpr std::string_view kApchatApplicationName        = "chat";
inline constexpr std::string_view kApchatDefaultRealm           = "apchat";

struct IthacaTransportConfig {
    std::string                                           profile_dir;
    std::string                                           default_realm{kApchatDefaultRealm};
    bool                                                  create_profile = true;
    bool                                                  log_to_profile = false;
    ithaca::log::Logger*                                  logger         = nullptr;
    ithaca::ap::transport::TransportOptions               transport;
    ithaca::ap::transport::ReconnectPolicy                reconnect{true, 1000, 30000, 0.2};
    std::string                                           primary_relay;
    std::optional<ithaca::ap::transport::RelayEndpoint>   secondary_relay;
    std::optional<ithaca::ap::transport::RelayFailoverPolicy> failover_policy;
    size_t                                                anti_hol_watermark_bytes = kAntiHolBacklogWatermarkBytes;
};

// Adapter spojujici Single-Actor jadro ChatServiceV2 s fasadou ithaca::ap::device::Device.
// - Konfiguruje Device::Options s contact_applications = {"chat"}, default_realm = "apchat",
//   secondary_relay a failover_policy.
// - Synchronizuje overena zarizeni kontaktu z ChatStoreV2::listAllContactDevices() do Device::setContactPeers().
// - Synchronizuje skupinove hrany do relay pres Device::syncGroupEdges().
// - Cte prichozi ramce z Session pres FrameReaderV2 -> ChatServiceV2::onPeerFrame().
// - Odesila odchozi ramce z ChatServiceV2::takeNextOutboundFrame() s anti-HoL watermarkem (P3/P4 jen kdyz
//   session.sendBacklogBytes() < watermark a fronty P0..P2 jsou prazdne).
// - Propaguje onNetworkChanged() -> Device::reconnectNow() a wipeDevice() -> smazani profilu.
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

    // Synchronizuje vsechna overena neblokovana zarizeni kontaktu z ChatStoreV2 do Device::setContactPeers().
    Status syncContactPeers();

    // Synchronizuje hrany skupiny (nebo vsech znamych skupin) do relay pres Device::syncGroupEdges(), je-li pripojeno.
    Status syncGroupEdges(const ConversationId& group_id);
    Status syncAllGroupEdges();

    // Nastavi primarni relay (je-li zadan), synchronizuje kontakty a spusti Device::connect().
    Status connect();
    void   disconnect();
    // Odpoji Device, uvolni zamek profilu a bezpecne skartuje slozku profilu (volano z wipeDevice()).
    void   wipeProfileAndDisconnect();

    // Mobilni/sitova zmena: oznami ChatServiceV2 a ihned vyvola Device::reconnectNow().
    Status onNetworkChanged();

    // ---- Pozvanky kontaktu a sprava hran (propojeni ChatServiceV2 <-> Device::invite* / removeContact) ----
    Result<CreatedInvite>   createInvite(std::string_view display_name = {}, ByteView signed_device_list = {});
    Status                  cancelInvite(const InviteHandle& handle);
    Status                  fetchInvite(const InviteHandle& handle);
    Result<AcceptedInvite>  acceptInvite(std::string_view code, ByteView box_a,
                                         std::string_view display_name = {}, ByteView signed_device_list = {});
    Result<CompletedInvite> completeInvite(const InviteHandle& handle, ByteView box_b = {});
    Status                  rejectInvite(const InviteHandle& handle);
    Status                  removeContact(const UserFp& user_fp, std::string_view peer_user_id = {});

    // Nacte dostupna data z relace, slozi ramce pres FrameReaderV2 a preda je do ChatServiceV2::onPeerFrame().
    Status pumpSessionInbound(ithaca::ap::device::Session& session, FrameReaderV2& reader,
                              const crypto::P256PublicKey& peer_signing_pub, int timeout_ms = 0);

    // Odesle az `max_frames` odchozich ramcu z QoS fronty s anti-HoL watermarkem pro P3/P4.
    Result<size_t> pumpSessionOutbound(ithaca::ap::device::Session& session, uint64_t now_ms = 0,
                                       size_t max_frames = 64);

    bool shouldAllowBulkSend(const ithaca::ap::device::Session& session) const noexcept {
        return session.sendBacklogBytes() < config_.anti_hol_watermark_bytes;
    }

    bool                              hasDevice() const noexcept { return device_ != nullptr; }
    ithaca::ap::device::Device&       device() noexcept { return *device_; }
    const ithaca::ap::device::Device& device() const noexcept { return *device_; }
    size_t                            antiHolWatermarkBytes() const noexcept { return config_.anti_hol_watermark_bytes; }

private:
    IthacaTransportAdapter(ChatServiceV2& service, IthacaTransportConfig config,
                           std::unique_ptr<ithaca::ap::device::Device> device) noexcept;

    ChatServiceV2&                              service_;
    IthacaTransportConfig                       config_;
    std::unique_ptr<ithaca::ap::device::Device> device_;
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
