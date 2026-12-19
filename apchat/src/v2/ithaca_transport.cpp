// @component apchat_transport_v2
// @purpose   Implementace IthacaTransportAdapter: Device::Options, ContactDirectoryBridge, anti-HoL pump a createCallDatagramLink.
// @depends   core, crypto, net, ap_device, ap_transport, apchat_service_v2
// @thread    any
#include <apchat/v2/ithaca_transport.h>

#include <cstring>
#include <utility>
#include <vector>

namespace apchat::v2 {

ithaca::ap::device::Device::Options IthacaTransportAdapter::buildDeviceOptions(
    const ChatServiceV2& service, const IthacaTransportConfig& config) {
    ithaca::ap::device::Device::Options opts;
    opts.directory               = config.profile_dir;
    opts.create                  = config.create_profile;
    opts.default_realm           = config.default_realm;
    opts.device_keys             = service.sharedDeviceKeys();
    opts.logger                  = config.logger;
    opts.log_to_profile          = config.log_to_profile;
    opts.transport               = config.transport;
    opts.reconnect               = config.reconnect;
    opts.contact_applications    = {std::string(kApchatApplicationName)};
    opts.client_role_applications = {std::string(kApchatApplicationName)};

    if (config.secondary_relay.has_value()) {
        opts.secondary_relay = config.secondary_relay;
    } else if (auto svc_sec = service.secondaryRelay(); svc_sec.has_value()) {
        ithaca::ap::transport::RelayEndpoint ep;
        ep.host        = std::move(svc_sec->host);
        ep.service_key = svc_sec->service_key;
        opts.secondary_relay = std::move(ep);
    }

    if (config.failover_policy.has_value()) {
        opts.failover = *config.failover_policy;
    } else {
        const RelayFailoverConfig fp = service.failoverPolicy();
        opts.failover.failover_after_failures = fp.failover_after_failures;
        opts.failover.primary_probe_ms        = fp.primary_probe_ms;
    }

    return opts;
}

IthacaTransportAdapter::IthacaTransportAdapter(ChatServiceV2& service, IthacaTransportConfig config,
                                               std::unique_ptr<ithaca::ap::device::Device> device) noexcept
    : service_(service), config_(std::move(config)), device_(std::move(device)) {}

IthacaTransportAdapter::~IthacaTransportAdapter() {
    service_.setContactPeersSyncCallback(nullptr);
    service_.setTransportDisconnectCallback(nullptr);
    if (device_) {
        device_->disconnect();
    }
}

Result<std::unique_ptr<IthacaTransportAdapter>> IthacaTransportAdapter::open(ChatServiceV2& service,
                                                                             IthacaTransportConfig config) {
    if (config.anti_hol_watermark_bytes == 0) {
        config.anti_hol_watermark_bytes = kAntiHolBacklogWatermarkBytes;
    }
    ithaca::ap::device::Device::Options opts = buildDeviceOptions(service, config);
    auto dev_res = ithaca::ap::device::Device::open(std::move(opts));
    if (!dev_res.ok()) return dev_res.error();

    auto adapter = std::unique_ptr<IthacaTransportAdapter>(
        new IthacaTransportAdapter(service, std::move(config), dev_res.take()));

    // Registrace synchronizace ContactPeers a odpojeni pro wipeDevice() v ChatServiceV2.
    IthacaTransportAdapter* raw = adapter.get();
    service.setContactPeersSyncCallback([raw]() { (void)raw->syncContactPeers(); });
    service.setTransportDisconnectCallback([raw]() { raw->disconnect(); });

    // Pocatecni synchronizace overenych zarizeni kontaktu z ChatStoreV2.
    if (const Status st = adapter->syncContactPeers(); !st.ok()) {
        return st;
    }
    return adapter;
}

Status IthacaTransportAdapter::syncContactPeers() {
    auto devices = service_.listAllContactDevices();
    if (!devices.ok()) return devices.error();

    std::vector<ithaca::ap::device::ContactPeer> peers;
    peers.reserve(devices.value().size());
    for (const ContactDeviceRecord& rec : devices.value()) {
        ithaca::ap::device::ContactPeer peer;
        peer.device_id          = rec.device_id;
        peer.signing_public_key = rec.signing_public_key;
        peer.user_fp            = rec.user_fp;
        peers.push_back(peer);
    }
    device_->setContactPeers(std::move(peers));
    return okStatus();
}

Status IthacaTransportAdapter::connect() {
    const std::string relay = !config_.primary_relay.empty() ? config_.primary_relay : service_.primaryRelay();
    if (!relay.empty()) {
        const auto st = device_->status();
        if (!st.started && st.settings.relay != relay) {
            if (const Status set_st = device_->setSetting("relay", relay); !set_st.ok()) {
                return set_st;
            }
        }
    }
    if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
        return sync_st;
    }
    return device_->connect();
}

void IthacaTransportAdapter::disconnect() {
    if (device_) {
        device_->disconnect();
    }
}

Status IthacaTransportAdapter::onNetworkChanged() {
    const Status st = service_.onNetworkChanged();
    if (device_) {
        device_->reconnectNow();
    }
    return st;
}

Result<CreatedInvite> IthacaTransportAdapter::createInvite(std::string_view display_name, ByteView signed_device_list) {
    auto created = service_.createInvite(display_name, signed_device_list);
    if (!created.ok()) return created.error();
    if (device_ && device_->status().connected) {
        if (const Status st = device_->createInvite(created.value().handle, created.value().box_a); !st.ok()) {
            return st;
        }
    }
    return created;
}

Status IthacaTransportAdapter::cancelInvite(const InviteHandle& handle) {
    Status dev_st = okStatus();
    if (device_ && device_->status().connected) {
        dev_st = device_->cancelInvite(handle);
    }
    const Status svc_st = service_.cancelInvite(handle);
    return !dev_st.ok() ? dev_st : svc_st;
}

Status IthacaTransportAdapter::fetchInvite(const InviteHandle& handle) {
    if (!device_) return makeError(ErrorCode::Internal, "IthacaTransportAdapter: device is null");
    return device_->fetchInvite(handle);
}

Result<AcceptedInvite> IthacaTransportAdapter::acceptInvite(std::string_view code, ByteView box_a,
                                                            std::string_view display_name,
                                                            ByteView signed_device_list) {
    auto accepted = service_.acceptInvite(code, box_a, display_name, signed_device_list);
    if (!accepted.ok()) return accepted.error();
    if (device_ && device_->status().connected) {
        if (const Status st = device_->acceptInvite(accepted.value().handle, accepted.value().box_b); !st.ok()) {
            return st;
        }
    }
    return accepted;
}

Result<CompletedInvite> IthacaTransportAdapter::completeInvite(const InviteHandle& handle, ByteView box_b) {
    auto completed = service_.completeInvite(handle, box_b);
    if (!completed.ok()) return completed.error();
    if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
        return sync_st;
    }
    if (device_ && device_->status().connected) {
        if (const Status st = device_->completeInvite(handle); !st.ok()) {
            return st;
        }
    }
    return completed;
}

Status IthacaTransportAdapter::rejectInvite(const InviteHandle& handle) {
    Status dev_st = okStatus();
    if (device_ && device_->status().connected) {
        dev_st = device_->rejectInvite(handle);
    }
    const Status svc_st = service_.rejectInvite(handle);
    return !dev_st.ok() ? dev_st : svc_st;
}

Status IthacaTransportAdapter::removeContact(const UserFp& user_fp, std::string_view peer_user_id) {
    const Status svc_st = service_.removeContact(user_fp);
    if (!svc_st.ok()) return svc_st;
    if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
        return sync_st;
    }
    if (device_ && !peer_user_id.empty() && device_->status().connected) {
        return device_->removeContact(peer_user_id);
    }
    return okStatus();
}

Status IthacaTransportAdapter::pumpSessionInbound(ithaca::ap::device::Session& session, FrameReaderV2& reader,
                                                  const crypto::P256PublicKey& peer_signing_pub, int timeout_ms) {
    const ithaca::ap::device::Session::Received got = session.receive(timeout_ms);
    if (!got.data.empty()) {
        if (const Status feed_st = reader.feed(got.data); !feed_st.ok()) {
            return feed_st;
        }
        while (auto raw_body = reader.next()) {
            auto decoded = decodeFrameV2(*raw_body);
            if (!decoded.ok()) return decoded.error();
            if (const Status dispatch_st = service_.onPeerFrame(session.peerDeviceId(), session.peerAccountFp(),
                                                                decoded.value(), peer_signing_pub);
                !dispatch_st.ok()) {
                return dispatch_st;
            }
        }
    }
    if (got.closed) {
        service_.onPeerDisconnected(session.peerDeviceId());
    }
    return okStatus();
}

Result<size_t> IthacaTransportAdapter::pumpSessionOutbound(ithaca::ap::device::Session& session, uint64_t now_ms,
                                                           size_t max_frames) {
    size_t sent = 0;
    for (size_t i = 0; i < max_frames; ++i) {
        // Anti-HoL watermark: P3/P4 bulk prilohy odesilat jen pokud je podkladovy backlog pod limitem
        // a fronty P0..P2 jsou prazdne (striktni prioritu P0..P2 garantuje takeNextOutboundFrame).
        const bool allow_bulk = shouldAllowBulkSend(session);
        auto item = service_.takeNextOutboundFrame(now_ms, allow_bulk);
        if (!item.has_value()) {
            break;
        }
        if (const Status st = session.send(item->encoded_wire); !st.ok()) {
            return st;
        }
        ++sent;
    }
    return sent;
}

Result<std::unique_ptr<ithaca::ap::transport::NoiseDatagramLink>> createCallDatagramLink(
    CallEngine& call_engine,
    std::shared_ptr<ithaca::net::UdpProbe> socket,
    ithaca::net::Endpoint peer,
    bool allow_loopback,
    bool allow_peer_migration) {
    if (!call_engine.hasMediaKeys()) {
        return makeError(ErrorCode::InvalidArgument, "createCallDatagramLink: call engine has no derived media keys");
    }
    const auto call_id = call_engine.activeCallId();
    if (!call_id.has_value()) {
        return makeError(ErrorCode::InvalidArgument, "createCallDatagramLink: no active call");
    }
    const ByteView tx = call_engine.mediaKeyTx();
    const ByteView rx = call_engine.mediaKeyRx();
    if (tx.size() != ithaca::ap::transport::kDatagramKeySize ||
        rx.size() != ithaca::ap::transport::kDatagramKeySize) {
        return makeError(ErrorCode::Internal, "createCallDatagramLink: invalid media key length");
    }

    ithaca::ap::transport::NoiseDatagramLinkOptions opts;
    opts.socket               = std::move(socket);
    opts.peer                 = peer;
    opts.session_id           = *call_id;
    opts.allow_loopback       = allow_loopback;
    opts.allow_peer_migration = allow_peer_migration;
    std::memcpy(opts.keys.send_key.data(), tx.data(), ithaca::ap::transport::kDatagramKeySize);
    std::memcpy(opts.keys.recv_key.data(), rx.data(), ithaca::ap::transport::kDatagramKeySize);

    return ithaca::ap::transport::createNoiseDatagramLink(std::move(opts));
}

}  // namespace apchat::v2
