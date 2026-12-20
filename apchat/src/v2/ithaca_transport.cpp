// @component apchat_transport_v2
// @purpose   Implementace IthacaTransportAdapter: Device::Options, ContactDirectoryBridge, GroupEdgesSync, anti-HoL pump a createCallDatagramLink.
// @depends   io, util, crypto, ap_control, ap_identity
// @thread    any
#include <apchat/v2/ithaca_transport.h>

#include <ithaca/ap/control/messages.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/crypto/software_device_keys.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/crc32.h>
#include <ithaca/util/utf8_path.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <utility>
#include <vector>

namespace apchat::v2 {
namespace {

std::string toLowerHex(ByteView bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::string resolveMemberUserId(const UserFp& member_fp,
                                const UserFp& self_fp,
                                const std::string& self_device_user_id,
                                const std::vector<ContactRecord>& contacts) {
    if (member_fp == self_fp && ithaca::ap::control::validUserId(self_device_user_id)) {
        return self_device_user_id;
    }
    for (const auto& c : contacts) {
        if (c.user_fp == member_fp && !c.signed_device_list.empty()) {
            auto sdl = ithaca::ap::identity::decodeSignedDeviceList(c.signed_device_list);
            if (sdl.ok()) {
                auto dl = ithaca::ap::identity::parseDeviceList(sdl.value().list_bytes);
                if (dl.ok() && ithaca::ap::control::validUserId(dl.value().user_id)) {
                    return dl.value().user_id;
                }
            }
        }
    }
    return "u_" + toLowerHex(ByteView(member_fp.data(), 16));
}

}  // namespace

Result<std::shared_ptr<crypto::DeviceKeys>> loadOrCreateProfileSoftwareDeviceKeys(const std::string& profile_dir) {
    if (profile_dir.empty()) {
        auto gen = crypto::SoftwareDeviceKeys::generate();
        if (!gen.ok()) return gen.error();
        return std::shared_ptr<crypto::DeviceKeys>(gen.take());
    }

    const auto dir_path = ithaca::util::u8path(profile_dir);
    std::error_code ec;
    std::filesystem::create_directories(dir_path, ec);

    // 1. Pokud slozka uz ma CLI softwarove klice ap.device_keys + ap.device.json, nacteme je pro 100% kompatibilitu.
    const auto cli_keys_path  = dir_path / "ap.device_keys";
    const auto cli_state_path = dir_path / "ap.device.json";
    if (std::filesystem::is_regular_file(cli_keys_path, ec) &&
        std::filesystem::is_regular_file(cli_state_path, ec)) {
        static constexpr std::array<uint8_t, 8> kApKeysMagic = {'A', 'P', 'S', 'S', 'H', 'K', 'E', 'Y'};
        static constexpr size_t kApKeysFileSize = 8 + 1 + crypto::kSoftwareDeviceKeysSerializedSize + 4;
        auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), ithaca::util::u8str(cli_keys_path), 4096);
        if (!raw.ok()) return raw.error();
        auto& bytes = raw.value();
        auto wipe = [&]() {
            if (!bytes.empty()) crypto::secureZero(bytes.data(), bytes.size());
        };
        if (bytes.size() != kApKeysFileSize ||
            !std::equal(kApKeysMagic.begin(), kApKeysMagic.end(), bytes.begin()) ||
            bytes[8] != 1) {
            wipe();
            return makeError(ErrorCode::Format, "ap.device_keys has invalid header");
        }
        uint32_t stored_crc = 0;
        for (size_t i = 0; i < 4; ++i) {
            stored_crc |= static_cast<uint32_t>(bytes[kApKeysFileSize - 4 + i]) << (8 * i);
        }
        if (stored_crc != ithaca::util::crc32(bytes.data(), kApKeysFileSize - 4)) {
            wipe();
            return makeError(ErrorCode::Format, "ap.device_keys has invalid checksum");
        }
        auto loaded = crypto::SoftwareDeviceKeys::fromSerialized(
            ByteView(bytes.data() + 9, crypto::kSoftwareDeviceKeysSerializedSize));
        wipe();
        if (!loaded.ok()) return loaded.error();
        return std::shared_ptr<crypto::DeviceKeys>(loaded.take());
    }

    // 2. Jinak pouzijeme apchat_v2.device_keys (nekoliduje s kontrolou !has_state && has_keys v Profile::open).
    const auto v2_keys_path = dir_path / "apchat_v2.device_keys";
    const std::string v2_keys_u8 = ithaca::util::u8str(v2_keys_path);
    if (std::filesystem::is_regular_file(v2_keys_path, ec)) {
        auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), v2_keys_u8, 4096);
        if (!raw.ok()) return raw.error();
        auto& bytes = raw.value();
        auto loaded = crypto::SoftwareDeviceKeys::fromSerialized(bytes);
        if (!bytes.empty()) crypto::secureZero(bytes.data(), bytes.size());
        if (!loaded.ok()) return loaded.error();
        return std::shared_ptr<crypto::DeviceKeys>(loaded.take());
    }

    auto gen = crypto::SoftwareDeviceKeys::generate();
    if (!gen.ok()) return gen.error();
    const crypto::SecretBytes serialized = gen.value()->serialize();
    if (const Status st = ithaca::io::writePrivateFile(v2_keys_u8, serialized.view()); !st.ok()) {
        return st;
    }
    return std::shared_ptr<crypto::DeviceKeys>(gen.take());
}

ithaca::ap::device::Device::Options IthacaTransportAdapter::buildDeviceOptions(
    const ChatServiceV2& service, const IthacaTransportConfig& config) {
    ithaca::ap::device::Device::Options opts;
    opts.directory                = config.profile_dir;
    opts.create                   = config.create_profile;
    opts.default_realm            = config.default_realm.empty()
                                        ? std::string(kApchatDefaultRealm)
                                        : config.default_realm;
    opts.device_keys              = service.sharedDeviceKeys();
    opts.logger                   = config.logger;
    opts.log_to_profile           = config.log_to_profile;
    opts.transport                = config.transport;
    opts.reconnect                = config.reconnect;
    opts.contact_applications     = {std::string(kApchatApplicationName)};
    opts.client_role_applications = {std::string(kApchatApplicationName)};

    if (config.secondary_relay.has_value()) {
        opts.secondary_relay = config.secondary_relay;
    } else if (auto svc_sec = service.secondaryRelay(); svc_sec.has_value()) {
        ithaca::ap::transport::RelayEndpoint ep;
        ep.host              = std::move(svc_sec->host);
        ep.service_key       = svc_sec->service_key;
        opts.secondary_relay = std::move(ep);
    }

    if (config.failover_policy.has_value()) {
        opts.failover = *config.failover_policy;
    } else {
        const RelayFailoverConfig fp          = service.failoverPolicy();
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
    service_.setGroupEdgesSyncCallback(nullptr);
    service_.setTransportDisconnectCallback(nullptr);
    service_.setTransportWipeCallback(nullptr);
    if (device_) {
        device_->disconnect();
    }
}

Result<std::unique_ptr<IthacaTransportAdapter>> IthacaTransportAdapter::open(ChatServiceV2& service,
                                                                             IthacaTransportConfig config) {
    if (config.anti_hol_watermark_bytes == 0) {
        config.anti_hol_watermark_bytes = kAntiHolBacklogWatermarkBytes;
    }
    if (config.default_realm.empty()) {
        config.default_realm = std::string(kApchatDefaultRealm);
    }
    ithaca::ap::device::Device::Options opts = buildDeviceOptions(service, config);
    auto dev_res = ithaca::ap::device::Device::open(std::move(opts));
    if (!dev_res.ok()) return dev_res.error();

    auto adapter = std::unique_ptr<IthacaTransportAdapter>(
        new IthacaTransportAdapter(service, std::move(config), dev_res.take()));

    // Aplikace perzistovaneho rezimu invisible jeste pred prvnim connect().
    if (auto app_st = service.loadAppSettings(); app_st.ok()) {
        adapter->device_->setInvisible(app_st.value().is_invisible);
    }

    // Registrace synchronizace ContactPeers, GroupEdgesSync a wipe/odpojeni v ChatServiceV2.
    IthacaTransportAdapter* raw = adapter.get();
    service.setContactPeersSyncCallback([raw]() { (void)raw->syncContactPeers(); });
    service.setGroupEdgesSyncCallback([raw](const ConversationId& gid) { (void)raw->syncGroupEdges(gid); });
    service.setTransportDisconnectCallback([raw]() { raw->disconnect(); });
    service.setTransportWipeCallback([raw]() { raw->wipeProfileAndDisconnect(); });

    // Pocatecni synchronizace overenych zarizeni kontaktu z ChatStoreV2.
    if (const Status st = adapter->syncContactPeers(); !st.ok()) {
        return st;
    }
    return adapter;
}

Status IthacaTransportAdapter::syncContactPeers() {
    if (!device_) return makeError(ErrorCode::Io, "IthacaTransportAdapter: device is closed");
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

Status IthacaTransportAdapter::syncGroupEdges(const ConversationId& group_id) {
    if (!device_) return makeError(ErrorCode::Io, "IthacaTransportAdapter: device is closed");
    const auto dev_status = device_->status();
    if (!dev_status.connected) {
        return okStatus();
    }

    auto groups = service_.listGroups();
    if (!groups.ok()) return groups.error();

    const GroupRosterPayload* target = nullptr;
    for (const auto& g : groups.value()) {
        if (g.group_id == group_id) {
            target = &g;
            break;
        }
    }
    if (target == nullptr) {
        return okStatus();
    }

    std::vector<ContactRecord> contacts;
    if (auto c_res = service_.listContacts(); c_res.ok()) {
        contacts = std::move(c_res.value());
    }

    const UserFp self_fp = service_.selfUserFp();
    std::vector<std::string> member_ids;
    member_ids.reserve(target->members.size());
    for (const auto& m : target->members) {
        std::string uid = resolveMemberUserId(m.user_fp, self_fp, dev_status.user_id, contacts);
        if (ithaca::ap::control::validUserId(uid)) {
            member_ids.push_back(std::move(uid));
        }
    }
    std::sort(member_ids.begin(), member_ids.end());
    member_ids.erase(std::unique(member_ids.begin(), member_ids.end()), member_ids.end());

    const std::string group_id_hex = toLowerHex(group_id);
    return device_->syncGroupEdges(group_id_hex, member_ids, false);
}

Status IthacaTransportAdapter::syncAllGroupEdges() {
    if (!device_ || !device_->status().connected) {
        return okStatus();
    }
    auto groups = service_.listGroups();
    if (!groups.ok()) return groups.error();
    for (const auto& g : groups.value()) {
        if (const Status st = syncGroupEdges(g.group_id); !st.ok()) {
            return st;
        }
    }
    return okStatus();
}

Status IthacaTransportAdapter::connect() {
    if (!device_) return makeError(ErrorCode::Io, "IthacaTransportAdapter: device is closed");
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
    const Status conn_st = device_->connect();
    if (conn_st.ok() && device_->status().connected) {
        (void)syncAllGroupEdges();
    }
    return conn_st;
}

void IthacaTransportAdapter::disconnect() {
    if (device_) {
        device_->disconnect();
    }
}

void IthacaTransportAdapter::wipeProfileAndDisconnect() {
    if (device_) {
        device_->disconnect();
        (void)device_->deleteHardwareKeys();
        device_.reset();
    }
    if (!config_.profile_dir.empty()) {
        ChatStoreV2::cryptoShredPath(config_.profile_dir);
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
    if (device_) {
        if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
            return sync_st;
        }
        if (device_->status().connected) {
            if (const Status st = device_->acceptInvite(accepted.value().handle, accepted.value().box_b); !st.ok()) {
                return st;
            }
        }
    }
    return accepted;
}

Result<CompletedInvite> IthacaTransportAdapter::completeInvite(const InviteHandle& handle, ByteView box_b) {
    auto completed = service_.completeInvite(handle, box_b);
    if (!completed.ok()) return completed.error();
    if (device_) {
        if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
            return sync_st;
        }
        if (device_->status().connected) {
            if (const Status st = device_->completeInvite(handle); !st.ok()) {
                return st;
            }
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
    if (device_) {
        if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
            return sync_st;
        }
        if (!peer_user_id.empty() && device_->status().connected) {
            return device_->removeContact(peer_user_id);
        }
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
