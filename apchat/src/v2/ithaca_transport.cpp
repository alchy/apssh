// @component apchat_transport_v2
// @purpose   Implementace IthacaTransportAdapter: live event & session pump (C-01), PlatformDeviceKeys (C-07), service key pinning (H-01), realna identita (H-02), per-peer anti-HoL pump (M-05) a bezpecny wipe (H-04).
// @depends   io, util, crypto, ap_control, ap_identity, ap_secure
// @thread    any
#include <apchat/v2/ithaca_transport.h>

#include <ithaca/ap/control/messages.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/software_device_keys.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/crc32.h>
#include <ithaca/util/utf8_path.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#include <utility>
#include <vector>

namespace apchat::v2 {
namespace {

constexpr size_t   kConnectorWorkerCount = 4;
constexpr uint64_t kInitialBackoffMs     = 250;
constexpr uint64_t kMaxBackoffMs         = 30000;

uint64_t nowSteadyMs() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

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

int hexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool decodeHexSpan(std::string_view sv, std::vector<uint8_t>& out) {
    if (sv.empty() || (sv.size() % 2) != 0) return false;
    out.resize(sv.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        const int hi = hexNibble(sv[2 * i]);
        const int lo = hexNibble(sv[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool decodeBase64Token(std::string_view sv, std::vector<uint8_t>& out) {
    auto b64Val = [](char c) noexcept -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
        if (c >= '0' && c <= '9') return 52 + (c - '0');
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        return -1;
    };
    out.clear();
    uint32_t acc  = 0;
    int      bits = 0;
    for (char c : sv) {
        if (c == '=') break;
        const int v = b64Val(c);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
        }
    }
    return !out.empty();
}

struct VerifiedProfileIdentity {
    crypto::P256PublicKey user_public_key{};
    std::vector<uint8_t>  signed_device_list;
};

// Kryptograficky extrahuje user_public_key (SHA-256 preimage safety_code) a podepsany SignedDeviceList
// z <profile_dir>/ap.device.json bez zavislosti na internich nazvech poli JSONu.
std::optional<VerifiedProfileIdentity> tryLoadVerifiedAccountBundleFromProfile(
    const std::string& profile_dir,
    const std::string& expected_user_id,
    const UserFp& expected_account_fp) {
    if (profile_dir.empty()) return std::nullopt;
    const auto state_path = ithaca::util::u8path(profile_dir) / "ap.device.json";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(state_path, ec)) return std::nullopt;

    auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), ithaca::util::u8str(state_path), 262144);
    if (!raw.ok() || raw.value().empty()) return std::nullopt;

    const std::string_view text(reinterpret_cast<const char*>(raw.value().data()), raw.value().size());

    // Extrahujeme vsechny retezcove literaly v uvozovkach z JSON souboru.
    std::vector<std::string_view> literals;
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t q1 = text.find('"', pos);
        if (q1 == std::string_view::npos) break;
        size_t q2 = q1 + 1;
        bool escaped = false;
        while (q2 < text.size()) {
            if (escaped) {
                escaped = false;
            } else if (text[q2] == '\\') {
                escaped = true;
            } else if (text[q2] == '"') {
                break;
            }
            ++q2;
        }
        if (q2 >= text.size()) break;
        const std::string_view tok = text.substr(q1 + 1, q2 - q1 - 1);
        if (tok.size() >= 64 && tok.size() <= 32768) {
            literals.push_back(tok);
        }
        pos = q2 + 1;
    }

    std::optional<crypto::P256PublicKey> found_pub;
    std::vector<uint8_t> decoded;
    for (const std::string_view tok : literals) {
        bool ok = false;
        if (tok.size() == 130) {
            ok = decodeHexSpan(tok, decoded);
        } else if (tok.size() >= 86 && tok.size() <= 92) {
            ok = decodeBase64Token(tok, decoded);
        }
        if (!ok || decoded.size() != 65) continue;
        crypto::P256PublicKey candidate{};
        std::memcpy(candidate.data(), decoded.data(), 65);
        auto fp = ithaca::ap::secure::userKeyFingerprint(candidate);
        if (fp.ok() && fp.value() == expected_account_fp) {
            found_pub = candidate;
            break;
        }
    }
    if (!found_pub.has_value()) return std::nullopt;

    uint64_t best_ver = 0;
    std::vector<uint8_t> best_sdl;
    for (const std::string_view tok : literals) {
        if (!decodeHexSpan(tok, decoded) && !decodeBase64Token(tok, decoded)) {
            continue;
        }
        if (decoded.size() < 64 || decoded.size() > kMaxInviteDeviceListBytes) continue;
        InviteBundle bundle;
        bundle.version            = 1;
        bundle.user_public_key    = *found_pub;
        bundle.signed_device_list = decoded;
        auto ver = verifyInviteBundle(bundle);
        if (!ver.ok()) continue;
        if (!expected_user_id.empty() && ver.value().user_id != expected_user_id) {
            continue;
        }
        if (ver.value().version >= best_ver) {
            best_ver = ver.value().version;
            best_sdl = decoded;
        }
    }
    if (best_sdl.empty()) return std::nullopt;

    VerifiedProfileIdentity out;
    out.user_public_key    = *found_pub;
    out.signed_device_list = std::move(best_sdl);
    return out;
}

class DeviceSessionStream final : public PeerSessionStream {
public:
    explicit DeviceSessionStream(std::unique_ptr<ithaca::ap::device::Session> sess) noexcept
        : sess_(std::move(sess)) {}

    ithaca::ap::control::Id16 sessionId() const noexcept override { return sess_->sessionId(); }
    DeviceId peerDeviceId() const noexcept override { return sess_->peerDeviceId(); }
    std::optional<UserFp> peerAccountFp() const noexcept override { return sess_->peerAccountFp(); }
    Status waitOpen(int timeout_ms) override { return sess_->waitOpen(timeout_ms); }
    Status send(ByteView data) override { return sess_->send(data); }
    ithaca::ap::device::Session::Received receive(int timeout_ms) override { return sess_->receive(timeout_ms); }
    size_t sendBacklogBytes() const noexcept override { return sess_->sendBacklogBytes(); }
    void close() override { sess_->close(); }

private:
    std::unique_ptr<ithaca::ap::device::Session> sess_;
};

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

Result<std::shared_ptr<crypto::DeviceKeys>> openProfileDeviceKeys(const std::string& profile_dir,
                                                                  bool allow_software_keys_for_tests) {
    if (allow_software_keys_for_tests) {
        return loadOrCreateProfileSoftwareDeviceKeys(profile_dir);
    }
    if (profile_dir.empty()) {
        return makeError(ErrorCode::InvalidArgument,
                         "openProfileDeviceKeys: profile_dir is required when hardware keys are enforced");
    }
    std::error_code ec;
    const auto dir_path = ithaca::util::u8path(profile_dir);
    std::filesystem::create_directories(dir_path, ec);
    if (ec) {
        return makeError(ErrorCode::Io, "openProfileDeviceKeys: failed to create profile_dir");
    }

    auto profile_id_res = crypto::PlatformDeviceKeys::profileIdFromDirectory(profile_dir);
    if (!profile_id_res.ok()) return profile_id_res.error();

    crypto::PlatformDeviceKeys::Options pk_opts;
    pk_opts.service_name            = std::string(kApchatKeychainServiceName);
    pk_opts.account_or_profile_id   = profile_id_res.take();
    pk_opts.metadata_dir            = profile_dir;
    pk_opts.create_if_missing       = true;
    pk_opts.allow_software_fallback = false;
    auto opened = crypto::PlatformDeviceKeys::open(pk_opts);
    if (!opened.ok()) return opened.error();
    return std::shared_ptr<crypto::DeviceKeys>(opened.take());
}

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

struct IthacaTransportAdapter::Runtime {
    struct AuthorizedPeerInfo {
        crypto::P256PublicKey signing_pub{};
        std::optional<UserFp> account_fp;
    };

    struct ActivePeerSession {
        std::unique_ptr<PeerSessionStream> stream;
        FrameReaderV2                      reader;
        crypto::P256PublicKey              peer_signing_pub{};
        std::optional<UserFp>              peer_account_fp;
        bool                               is_outgoing = false;
    };

    struct PeerBackoffState {
        uint64_t last_attempt_ms = 0;
        uint64_t backoff_ms      = 0;
        bool     connecting      = false;
    };

    struct HandshakeJob {
        bool                      is_outgoing = false;
        ithaca::ap::control::Id16 session_id{};
        DeviceId                  peer_device_id{};
    };

    struct CompletedHandshake {
        bool                               ok          = false;
        bool                               is_outgoing = false;
        DeviceId                           peer_device_id{};
        std::unique_ptr<PeerSessionStream> stream;
        crypto::P256PublicKey              peer_signing_pub{};
        std::optional<UserFp>              peer_account_fp;
    };

    mutable std::mutex                             pump_step_mutex;
    std::map<DeviceId, ActivePeerSession>          active_sessions;
    std::map<DeviceId, PeerBackoffState>           peer_backoff;

    std::mutex                                     invite_box_mutex;
    std::map<InviteHandle, std::vector<uint8_t>>   fetched_box_a;
    std::map<InviteHandle, std::vector<uint8_t>>   received_box_b;

    std::mutex                                     worker_mutex;
    std::condition_variable                        job_cv;
    std::condition_variable                        pump_cv;
    std::deque<HandshakeJob>                       handshake_jobs;
    std::deque<CompletedHandshake>                 completed_handshakes;
    bool                                           workers_running = false;
    bool                                           stopping        = false;
    bool                                           wake_signaled   = false;
    std::thread                                    pump_thread;
    std::vector<std::thread>                       connector_threads;

    void wakePump() {
        {
            std::lock_guard<std::mutex> lk(worker_mutex);
            wake_signaled = true;
        }
        pump_cv.notify_one();
    }

    std::optional<AuthorizedPeerInfo> resolveAuthorizedPeer(ChatServiceV2& service,
                                                            ithaca::ap::device::Device* dev,
                                                            const DeviceId& peer_dev,
                                                            const std::optional<UserFp>& claimed_fp) {
        if (peer_dev == service.deviceId()) {
            return std::nullopt;
        }
        const UserFp self_fp = service.selfUserFp();

        // 1. Vlastni zarizeni tehoz uctu (z overeneho SignedDeviceList v ChatServiceV2).
        for (const auto& [own_id, own_pub] : service.ownAccountDevices()) {
            if (own_id == peer_dev) {
                if (claimed_fp.has_value() && *claimed_fp != self_fp) {
                    return std::nullopt;
                }
                if (dev != nullptr) {
                    // Pokud Device nese aktivni seznam zarizeni uctu, zkontrolujeme, ze neni revokovane.
                    const auto dev_records = dev->devices();
                    if (!dev_records.empty()) {
                        bool present = false;
                        for (const auto& r : dev_records) {
                            if (r.device_id == peer_dev) {
                                present = true;
                                break;
                            }
                        }
                        if (!present) return std::nullopt;
                    }
                }
                return AuthorizedPeerInfo{own_pub, std::nullopt};
            }
        }

        // 2. Overena neblokovana zarizeni kontaktu z ChatStoreV2::listAllContactDevices().
        auto contact_devs = service.listAllContactDevices();
        if (!contact_devs.ok()) return std::nullopt;
        for (const auto& cd : contact_devs.value()) {
            if (cd.device_id != peer_dev) continue;
            if (claimed_fp.has_value() && *claimed_fp != cd.user_fp) {
                return std::nullopt;
            }
            auto derived_id = ithaca::ap::secure::deviceIdOf(cd.signing_public_key);
            if (!derived_id.ok() || derived_id.value() != peer_dev) {
                return std::nullopt;
            }
            return AuthorizedPeerInfo{cd.signing_public_key, cd.user_fp};
        }
        return std::nullopt;
    }

    CompletedHandshake executeHandshakeJob(IthacaTransportAdapter& adapter, const HandshakeJob& job) {
        CompletedHandshake res;
        res.is_outgoing    = job.is_outgoing;
        res.peer_device_id = job.peer_device_id;

        auto pre_auth = resolveAuthorizedPeer(adapter.service_, adapter.device_.get(),
                                              job.peer_device_id, std::nullopt);
        if (!pre_auth.has_value()) {
            if (!job.is_outgoing) {
                // Fail-closed: ihned odmitneme neznameho/neovereneho peera, at nezustava viset slot.
                if (adapter.config_.loopback_hooks.has_value()) {
                    if (adapter.config_.loopback_hooks->reject_incoming) {
                        (void)adapter.config_.loopback_hooks->reject_incoming(job.session_id);
                    } else if (adapter.config_.loopback_hooks->accept_incoming) {
                        auto acc = adapter.config_.loopback_hooks->accept_incoming(job.session_id);
                        if (acc.ok() && acc.value()) acc.value()->close();
                    }
                } else if (adapter.device_) {
                    (void)adapter.device_->rejectIncoming(job.session_id);
                }
                adapter.service_.emitExternalEvent(SecurityAlertEvent{
                    "unverified_peer_rejected",
                    "Rejected incoming chat session from unknown or unverified peer device",
                    job.peer_device_id});
            }
            return res;
        }

        const int timeout_ms = std::max(100, adapter.config_.connect_timeout_ms);
        std::unique_ptr<PeerSessionStream> stream;
        if (job.is_outgoing) {
            if (adapter.config_.loopback_hooks.has_value() &&
                adapter.config_.loopback_hooks->connect_to) {
                auto c = adapter.config_.loopback_hooks->connect_to(
                    job.peer_device_id, kApchatApplicationName, timeout_ms);
                if (!c.ok() || !c.value()) return res;
                stream = c.take();
            } else if (adapter.device_) {
                auto c = adapter.device_->connectTo(
                    job.peer_device_id, kApchatApplicationName, timeout_ms);
                if (!c.ok() || !c.value()) return res;
                stream = std::make_unique<DeviceSessionStream>(c.take());
            } else {
                return res;
            }
        } else {
            if (adapter.config_.loopback_hooks.has_value() &&
                adapter.config_.loopback_hooks->accept_incoming) {
                auto a = adapter.config_.loopback_hooks->accept_incoming(job.session_id);
                if (!a.ok() || !a.value()) return res;
                stream = a.take();
            } else if (adapter.device_) {
                auto a = adapter.device_->acceptIncoming(job.session_id);
                if (!a.ok() || !a.value()) return res;
                stream = std::make_unique<DeviceSessionStream>(a.take());
            } else {
                return res;
            }
        }

        if (!stream->waitOpen(timeout_ms).ok()) {
            stream->close();
            return res;
        }

        const DeviceId actual_peer = stream->peerDeviceId();
        const std::optional<UserFp> actual_fp = stream->peerAccountFp();
        if (actual_peer != job.peer_device_id) {
            stream->close();
            adapter.service_.emitExternalEvent(SecurityAlertEvent{
                "unverified_peer_rejected",
                "Peer device ID changed during session handshake",
                actual_peer});
            return res;
        }

        auto post_auth = resolveAuthorizedPeer(adapter.service_, adapter.device_.get(),
                                               actual_peer, actual_fp);
        if (!post_auth.has_value()) {
            stream->close();
            adapter.service_.emitExternalEvent(SecurityAlertEvent{
                "unverified_peer_rejected",
                "Authenticated session peer failed post-handshake contact/account verification",
                actual_peer});
            return res;
        }

        res.ok               = true;
        res.stream           = std::move(stream);
        res.peer_signing_pub = post_auth->signing_pub;
        res.peer_account_fp  = post_auth->account_fp;
        return res;
    }

    void admitCompletedHandshakeLocked(IthacaTransportAdapter& adapter, CompletedHandshake&& hs) {
        auto& bo = peer_backoff[hs.peer_device_id];
        if (hs.is_outgoing) {
            bo.connecting = false;
        }
        if (!hs.ok || !hs.stream) {
            if (hs.is_outgoing) {
                bo.last_attempt_ms = nowSteadyMs();
                bo.backoff_ms      = (bo.backoff_ms == 0)
                                         ? kInitialBackoffMs
                                         : std::min<uint64_t>(kMaxBackoffMs, bo.backoff_ms * 2);
            }
            return;
        }

        bo.backoff_ms      = 0;
        bo.last_attempt_ms = nowSteadyMs();

        auto existing_it = active_sessions.find(hs.peer_device_id);
        if (existing_it != active_sessions.end()) {
            // Deterministicke vyreseni soubezneho spojeni (glare): zarizeni s mensim DeviceId drzi odchozi relaci.
            const bool prefer_outgoing = (adapter.service_.deviceId() < hs.peer_device_id);
            if (existing_it->second.is_outgoing == prefer_outgoing && hs.is_outgoing != prefer_outgoing) {
                bool keep_tmp = true;
                FrameReaderV2 tmp_reader;
                (void)pumpStreamInbound(adapter.service_, *hs.stream, tmp_reader,
                                        hs.peer_signing_pub, 0, keep_tmp);
                hs.stream->close();
                return;
            }
            if (existing_it->second.stream) {
                bool keep_old = true;
                (void)pumpStreamInbound(adapter.service_, *existing_it->second.stream,
                                        existing_it->second.reader, existing_it->second.peer_signing_pub,
                                        0, keep_old);
                existing_it->second.stream->close();
            }
            active_sessions.erase(existing_it);
        }

        if (const Status open_st = adapter.service_.onLivePeerSessionOpened(
                hs.peer_device_id, hs.peer_account_fp);
            !open_st.ok()) {
            hs.stream->close();
            return;
        }

        ActivePeerSession sess;
        sess.stream           = std::move(hs.stream);
        sess.peer_signing_pub = hs.peer_signing_pub;
        sess.peer_account_fp  = hs.peer_account_fp;
        sess.is_outgoing      = hs.is_outgoing;
        active_sessions.emplace(hs.peer_device_id, std::move(sess));
    }

    bool pumpStreamInbound(ChatServiceV2& service, PeerSessionStream& stream,
                           FrameReaderV2& reader, const crypto::P256PublicKey& peer_signing_pub,
                           int timeout_ms, bool& keep_session) {
        keep_session = true;
        bool did_work = false;
        const auto got = stream.receive(timeout_ms);
        if (!got.data.empty()) {
            did_work = true;
            if (!reader.feed(got.data).ok()) {
                keep_session = false;
                return did_work;
            }
            while (auto raw_body = reader.next()) {
                auto decoded = decodeFrameV2(*raw_body);
                if (!decoded.ok()) {
                    keep_session = false;
                    return did_work;
                }
                if (!service.onPeerFrame(stream.peerDeviceId(), stream.peerAccountFp(),
                                         decoded.value(), peer_signing_pub).ok()) {
                    keep_session = false;
                    return did_work;
                }
            }
        }
        if (got.closed) {
            keep_session = false;
        }
        return did_work;
    }

    bool pumpStreamOutbound(IthacaTransportAdapter& adapter, PeerSessionStream& stream,
                            const DeviceId& peer_dev, uint64_t now_ms, size_t max_frames,
                            bool& keep_session) {
        keep_session = true;
        bool did_work = false;
        for (size_t i = 0; i < max_frames; ++i) {
            const bool allow_bulk = stream.sendBacklogBytes() < adapter.config_.anti_hol_watermark_bytes;
            auto item = adapter.service_.takeNextOutboundFrameForPeer(peer_dev, now_ms, allow_bulk);
            if (!item.has_value()) {
                break;
            }
            if (!stream.send(item->encoded_wire).ok()) {
                // Vratime neodeslany ramec zpet do per-peer fronty, aby o nej uzivatel pri vypadku spojeni neprisel!
                (void)adapter.service_.enqueueOutboundFrameForPeer(
                    peer_dev, std::move(item->frame), item->blob_is_big);
                keep_session = false;
                return did_work;
            }
            did_work = true;
        }
        return did_work;
    }
};

ithaca::ap::device::Device::Options IthacaTransportAdapter::buildDeviceOptions(
    const ChatServiceV2& service, const IthacaTransportConfig& config) {
    ithaca::ap::device::Device::Options opts;
    opts.directory                = config.profile_dir;
    opts.create                   = config.create_profile;
    opts.default_realm            = config.default_realm.empty()
                                        ? std::string(kApchatDefaultRealm)
                                        : config.default_realm;
    opts.device_keys              = service.sharedDeviceKeys();
    if (!opts.device_keys && !config.profile_dir.empty()) {
        if (auto keys = openProfileDeviceKeys(config.profile_dir, config.allow_software_keys_for_tests);
            keys.ok()) {
            opts.device_keys = keys.take();
        }
    }
    if (opts.device_keys && !config.allow_software_keys_for_tests) {
        opts.external_key_store_name = "platform_device_keys";
    }
    opts.logger                   = config.logger;
    opts.log_to_profile           = config.log_to_profile;
    opts.transport                = config.transport;
    // H-01: Striktni Zero-TOFU overeni service key pinu (DNS TXT _ap.<FQDN> nebo rucni 64-hex pin)!
    opts.require_service_key_pin  = config.require_service_key_pin;
    opts.allow_unverified_tofu    = config.allow_unverified_tofu;
    if (config.primary_service_key.has_value()) {
        opts.primary_service_key_pin = *config.primary_service_key;
    } else if (auto svc_pin = service.primaryServiceKey(); svc_pin.has_value()) {
        opts.primary_service_key_pin = *svc_pin;
    }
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
    : service_(service),
      config_(std::move(config)),
      device_(std::move(device)),
      rt_(std::make_unique<Runtime>()) {}

IthacaTransportAdapter::~IthacaTransportAdapter() {
    stopPumpWorkers();
    service_.setContactPeersSyncCallback(nullptr);
    service_.setGroupEdgesSyncCallback(nullptr);
    service_.setOutboundReadyCallback(nullptr);
    service_.setTransportDisconnectCallback(nullptr);
    service_.setTransportWipeCallback(nullptr);
    service_.setOrderedWipeCallbacks(nullptr, nullptr, nullptr);
    service_.setLiveTransportAttached(false);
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

    // L-19: Fail-closed ochrana soukromi uz pred prvnim connect() (is_invisible = true pri jakekoli chybe DB).
    if (auto app_st = service.loadAppSettings(); app_st.ok()) {
        adapter->device_->setInvisible(app_st.value().is_invisible);
    } else {
        adapter->device_->setInvisible(true);
    }

    service.setLiveTransportAttached(true);
    (void)adapter->syncSelfIdentityFromDevice();

    // Registrace synchronizace ContactPeers, GroupEdgesSync, wake pumpy a H-04 wipe kroku v ChatServiceV2.
    IthacaTransportAdapter* raw = adapter.get();
    service.setContactPeersSyncCallback([raw]() {
        (void)raw->syncContactPeers();
        raw->rt_->wakePump();
    });
    service.setGroupEdgesSyncCallback([raw](const ConversationId& gid) {
        (void)raw->syncGroupEdges(gid);
        raw->rt_->wakePump();
    });
    service.setOutboundReadyCallback([raw]() {
        raw->rt_->wakePump();
    });
    service.setTransportDisconnectCallback([raw]() { raw->disconnect(); });
    service.setTransportWipeCallback([raw]() { raw->wipeProfileAndDisconnect(); });
    service.setOrderedWipeCallbacks(
        [raw]() { return raw->stopAndCloseSessions(); },
        [raw]() { return raw->shredProfileDirectory(); },
        [raw]() { return raw->deleteTransportHardwareKeys(); });

    // Pocatecni synchronizace overenych zarizeni kontaktu z ChatStoreV2.
    if (const Status st = adapter->syncContactPeers(); !st.ok()) {
        return st;
    }
    return adapter;
}

Status IthacaTransportAdapter::syncSelfIdentityFromDevice() {
    if (!device_) return makeError(ErrorCode::Io, "IthacaTransportAdapter: device is closed");
    const auto st = device_->status();
    if (st.registration != ithaca::ap::profile::RegistrationState::Registered ||
        !st.safety_code.has_value()) {
        return okStatus();
    }

    const std::string dir = !st.directory.empty() ? st.directory : config_.profile_dir;
    if (auto verified = tryLoadVerifiedAccountBundleFromProfile(dir, st.user_id, *st.safety_code);
        verified.has_value()) {
        return service_.setSelfAccountIdentity(
            st.user_id, *st.safety_code, verified->user_public_key,
            std::move(verified->signed_device_list));
    }
    return service_.setSelfAccountIdentity(st.user_id, *st.safety_code);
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

void IthacaTransportAdapter::startPumpWorkers() {
    std::lock_guard<std::mutex> lk(rt_->worker_mutex);
    if (rt_->workers_running) return;
    rt_->stopping        = false;
    rt_->workers_running = true;

    rt_->connector_threads.reserve(kConnectorWorkerCount);
    for (size_t i = 0; i < kConnectorWorkerCount; ++i) {
        rt_->connector_threads.emplace_back([this]() {
            for (;;) {
                Runtime::HandshakeJob job;
                {
                    std::unique_lock<std::mutex> ulk(rt_->worker_mutex);
                    rt_->job_cv.wait(ulk, [this]() {
                        return rt_->stopping || !rt_->handshake_jobs.empty();
                    });
                    if (rt_->stopping && rt_->handshake_jobs.empty()) {
                        break;
                    }
                    job = rt_->handshake_jobs.front();
                    rt_->handshake_jobs.pop_front();
                }

                Runtime::CompletedHandshake done = rt_->executeHandshakeJob(*this, job);
                {
                    std::lock_guard<std::mutex> clk(rt_->worker_mutex);
                    rt_->completed_handshakes.push_back(std::move(done));
                    rt_->wake_signaled = true;
                }
                rt_->pump_cv.notify_one();
            }
        });
    }

    rt_->pump_thread = std::thread([this]() {
        bool did_work_last_pass = true;
        for (;;) {
            {
                std::unique_lock<std::mutex> ulk(rt_->worker_mutex);
                if (rt_->stopping) break;
                if (config_.loopback_hooks.has_value() && !did_work_last_pass &&
                    rt_->completed_handshakes.empty() && !rt_->wake_signaled) {
                    rt_->pump_cv.wait_for(ulk, std::chrono::milliseconds(5), [this]() {
                        return rt_->stopping || !rt_->completed_handshakes.empty() || rt_->wake_signaled;
                    });
                }
                if (rt_->stopping) break;
                rt_->wake_signaled = false;
            }

            size_t active_cnt = 0;
            {
                std::lock_guard<std::mutex> slk(rt_->pump_step_mutex);
                active_cnt = rt_->active_sessions.size();
            }
            const int wait_ms = did_work_last_pass ? 0 : (active_cnt > 0 ? 3 : 25);
            pumpOnce(wait_ms);

            {
                std::lock_guard<std::mutex> slk(rt_->pump_step_mutex);
                did_work_last_pass = !service_.peersWithPendingOutbound().empty();
            }
        }
    });
}

void IthacaTransportAdapter::stopPumpWorkers() {
    std::thread pump_to_join;
    std::vector<std::thread> connectors_to_join;
    {
        std::lock_guard<std::mutex> lk(rt_->worker_mutex);
        if (!rt_->workers_running) {
            // I kdyz background vlakna nebezela (napr. jen pumpOnce() v testech), uzavreme otevrene relace.
            std::lock_guard<std::mutex> slk(rt_->pump_step_mutex);
            for (auto& [did, sess] : rt_->active_sessions) {
                if (sess.stream) sess.stream->close();
                service_.onPeerDisconnected(did);
            }
            rt_->active_sessions.clear();
            rt_->peer_backoff.clear();
            return;
        }
        rt_->stopping        = true;
        rt_->workers_running = false;
        rt_->handshake_jobs.clear();
        pump_to_join       = std::move(rt_->pump_thread);
        connectors_to_join = std::move(rt_->connector_threads);
    }
    rt_->job_cv.notify_all();
    rt_->pump_cv.notify_all();

    if (pump_to_join.joinable() && pump_to_join.get_id() != std::this_thread::get_id()) {
        pump_to_join.join();
    }
    for (auto& t : connectors_to_join) {
        if (t.joinable() && t.get_id() != std::this_thread::get_id()) {
            t.join();
        }
    }

    {
        std::lock_guard<std::mutex> lk(rt_->worker_mutex);
        while (!rt_->completed_handshakes.empty()) {
            if (rt_->completed_handshakes.front().stream) {
                rt_->completed_handshakes.front().stream->close();
            }
            rt_->completed_handshakes.pop_front();
        }
    }
    {
        std::lock_guard<std::mutex> slk(rt_->pump_step_mutex);
        for (auto& [did, sess] : rt_->active_sessions) {
            if (sess.stream) sess.stream->close();
            service_.onPeerDisconnected(did);
        }
        rt_->active_sessions.clear();
        rt_->peer_backoff.clear();
    }
}

void IthacaTransportAdapter::pumpOnce(int wait_events_ms) {
    std::lock_guard<std::mutex> step_lock(rt_->pump_step_mutex);
    if (!device_ && !config_.loopback_hooks.has_value()) return;

    bool async_workers = false;
    {
        std::lock_guard<std::mutex> lk(rt_->worker_mutex);
        async_workers = rt_->workers_running && !rt_->stopping;
    }

    // 1. Odber ithaca::ap::device::Event udalosti.
    std::vector<ithaca::ap::device::Event> events;
    if (config_.loopback_hooks.has_value() && config_.loopback_hooks->wait_events) {
        events = config_.loopback_hooks->wait_events(wait_events_ms);
    } else if (device_) {
        events = device_->waitEvents(wait_events_ms);
    }

    auto emitGatewaySnapshot = [&](std::string extra_err = {}, int64_t retry_after = 0) {
        if (!device_) return;
        const auto st = device_->status();
        GatewayChangedEvent gev;
        gev.connected            = st.connected;
        gev.gateway_state        = ithaca::ap::device::gatewayStateName(st.gateway_state);
        gev.primary_pin_mismatch = st.primary_pin_mismatch;
        gev.pin_source           = st.pin_source;
        gev.active_relay         = !st.settings.relay.empty() ? st.settings.relay : config_.primary_relay;
        gev.user_id              = st.user_id;
        gev.error                = std::move(extra_err);
        gev.retry_after_sec      = retry_after;
        service_.emitExternalEvent(std::move(gev));

        if (st.primary_pin_mismatch ||
            st.gateway_state == ithaca::ap::device::GatewayState::PinMismatchMitm) {
            service_.emitExternalEvent(SecurityAlertEvent{
                "pin_mismatch_mitm",
                "Relay service public key does not match pinned X25519 key (possible MITM)",
                std::nullopt});
        }
    };

    for (const auto& ev : events) {
        using namespace ithaca::ap::device;
        std::visit(
            [&](const auto& e) {
                using E = std::decay_t<decltype(e)>;
                if constexpr (std::is_same_v<E, Connected>) {
                    (void)syncSelfIdentityFromDevice();
                    (void)syncContactPeers();
                    (void)syncAllGroupEdges();
                    emitGatewaySnapshot();
                } else if constexpr (std::is_same_v<E, ConnectionChanged>) {
                    (void)syncSelfIdentityFromDevice();
                    if (e.connected) {
                        (void)syncContactPeers();
                        (void)syncAllGroupEdges();
                    }
                    emitGatewaySnapshot(e.detail);
                } else if constexpr (std::is_same_v<E, RegistrationStarted>) {
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "started", {}, e.registration_code, {}, {}});
                } else if constexpr (std::is_same_v<E, RegistrationEmailConfirmed>) {
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "totp_required", {}, {}, {}, {}});
                } else if constexpr (std::is_same_v<E, RegistrationCompleted>) {
                    (void)service_.setSelfAccountIdentity(e.user_id, e.safety_code);
                    (void)syncSelfIdentityFromDevice();
                    (void)syncContactPeers();
                    (void)syncAllGroupEdges();
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "completed", e.user_id, {}, {}, {}});
                    emitGatewaySnapshot();
                } else if constexpr (std::is_same_v<E, RegistrationEnded>) {
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "failed", {}, {}, {}, e.reason});
                } else if constexpr (std::is_same_v<E, DeviceAddStarted>) {
                    service_.emitExternalEvent(PairRequestEvent{
                        "totp_required", {}, {}, {}});
                } else if constexpr (std::is_same_v<E, PairingCodeReady>) {
                    service_.emitExternalEvent(PairRequestEvent{
                        "pairing_code_ready", toLowerHex(e.pairing_code), {}, {}});
                } else if constexpr (std::is_same_v<E, DeviceAddRequested>) {
                    service_.emitExternalEvent(PairRequestEvent{
                        "approval_requested", toLowerHex(e.pairing_code), e.new_device_id, e.device_name});
                } else if constexpr (std::is_same_v<E, DeviceAddResolved>) {
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "device_add_" + e.outcome, {}, {}, {}, {}});
                } else if constexpr (std::is_same_v<E, DeviceAddCompleted>) {
                    (void)service_.setSelfAccountIdentity(e.user_id, e.safety_code);
                    (void)syncSelfIdentityFromDevice();
                    (void)syncContactPeers();
                    (void)syncAllGroupEdges();
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "device_add_completed", e.user_id, {}, {}, {}});
                    emitGatewaySnapshot();
                } else if constexpr (std::is_same_v<E, DeviceAddEnded>) {
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "failed", {}, {}, {}, e.reason});
                } else if constexpr (std::is_same_v<E, DevicesChanged>) {
                    (void)syncSelfIdentityFromDevice();
                    const std::string uid = device_ ? device_->status().user_id : std::string{};
                    service_.emitExternalEvent(RegistrationUpdatedEvent{
                        "devices_updated", uid, {}, {}, {}});
                } else if constexpr (std::is_same_v<E, AccountLost>) {
                    service_.emitExternalEvent(SecurityAlertEvent{
                        "account_lost", "Device was revoked or account was lost on relay", std::nullopt});
                    emitGatewaySnapshot("account_lost");
                } else if constexpr (std::is_same_v<E, StorageFailed>) {
                    service_.emitExternalEvent(SecurityAlertEvent{
                        "storage_failed", e.what + ": " + e.detail, std::nullopt});
                } else if constexpr (std::is_same_v<E, IncomingSession>) {
                    if (e.application != kApchatApplicationName) {
                        if (device_) {
                            (void)device_->rejectIncoming(e.session_id);
                        }
                        return;
                    }
                    Runtime::HandshakeJob job{false, e.session_id, e.from_device_id};
                    if (async_workers) {
                        {
                            std::lock_guard<std::mutex> lk(rt_->worker_mutex);
                            rt_->handshake_jobs.push_back(job);
                        }
                        rt_->job_cv.notify_one();
                    } else {
                        auto done = rt_->executeHandshakeJob(*this, job);
                        rt_->admitCompletedHandshakeLocked(*this, std::move(done));
                    }
                } else if constexpr (std::is_same_v<E, InviteCreated>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "created";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteCancelCompleted> ||
                                     std::is_same_v<E, InviteCancelledReceived>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "cancelled";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteFetched>) {
                    {
                        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
                        rt_->fetched_box_a[e.handle] = e.box;
                    }
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "fetched";
                    iev.box_a  = e.box;
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteAccepted>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "accepted";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteRequestReceived>) {
                    {
                        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
                        rt_->received_box_b[e.handle] = e.box;
                    }
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "accepted";
                    iev.box_b  = e.box;
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteCompleted> ||
                                     std::is_same_v<E, InviteResultReceived>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "completed";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteRejected>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "rejected";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, InviteStatusReceived>) {
                    InviteUpdatedEvent iev;
                    iev.handle = e.handle;
                    iev.state  = "status_received";
                    service_.emitExternalEvent(std::move(iev));
                } else if constexpr (std::is_same_v<E, OperationFailed>) {
                    std::string subcode = "operation_failed";
                    if (e.error == "throttled") subcode = "throttled";
                    else if (e.error.find("pin") != std::string::npos) subcode = "pin_mismatch_mitm";
                    else if (e.error.find("dns") != std::string::npos) subcode = "dns_pin_missing";

                    service_.emitExternalEvent(SecurityAlertEvent{
                        subcode, e.operation + ": " + e.error, std::nullopt});
                    if (e.operation.find("register") != std::string::npos ||
                        e.operation.find("device_add") != std::string::npos) {
                        service_.emitExternalEvent(RegistrationUpdatedEvent{
                            "failed", {}, {}, {}, e.error});
                    }
                    if (e.operation.find("invite") != std::string::npos) {
                        InviteUpdatedEvent iev;
                        iev.state = "failed";
                        iev.error = e.error;
                        service_.emitExternalEvent(std::move(iev));
                    }
                    emitGatewaySnapshot(e.error, static_cast<int64_t>(e.retry_after));
                }
            },
            ev);
    }

    // 2. Prijeti dokoncenych asynchronnich handshaku z connector workeru.
    {
        std::deque<Runtime::CompletedHandshake> ready;
        {
            std::lock_guard<std::mutex> lk(rt_->worker_mutex);
            ready.swap(rt_->completed_handshakes);
        }
        while (!ready.empty()) {
            rt_->admitCompletedHandshakeLocked(*this, std::move(ready.front()));
            ready.pop_front();
        }
    }

    // 3. Pumpa vsech aktivnich relaci (inbound + per-peer outbound s anti-HoL watermarkem).
    std::vector<DeviceId> closed_peers;
    const uint64_t now_ms = nowSteadyMs();
    for (auto& [peer_dev, sess] : rt_->active_sessions) {
        if (!sess.stream) {
            closed_peers.push_back(peer_dev);
            continue;
        }
        bool keep_in = true;
        (void)rt_->pumpStreamInbound(service_, *sess.stream, sess.reader,
                                     sess.peer_signing_pub, 0, keep_in);
        if (!keep_in) {
            closed_peers.push_back(peer_dev);
            continue;
        }
        bool keep_out = true;
        (void)rt_->pumpStreamOutbound(*this, *sess.stream, peer_dev, now_ms, 64, keep_out);
        if (!keep_out) {
            closed_peers.push_back(peer_dev);
        }
    }
    for (const auto& dead_peer : closed_peers) {
        auto it = rt_->active_sessions.find(dead_peer);
        if (it != rt_->active_sessions.end()) {
            if (it->second.stream) it->second.stream->close();
            rt_->active_sessions.erase(it);
        }
        service_.onPeerDisconnected(dead_peer);
    }

    // 4. Otevreni odchozich "chat" relaci pro peery s cekajicimi odchozimi ramci (na bounded connector poolu).
    const bool relay_ready = config_.loopback_hooks.has_value() ||
                             (device_ != nullptr && device_->status().connected);
    if (relay_ready) {
        const auto pending_peers = service_.peersWithPendingOutbound();
        const uint64_t cur_ms    = nowSteadyMs();
        for (const auto& target_dev : pending_peers) {
            if (target_dev == service_.deviceId()) continue;
            if (rt_->active_sessions.find(target_dev) != rt_->active_sessions.end()) continue;
            auto& bo = rt_->peer_backoff[target_dev];
            if (bo.connecting) continue;
            if (bo.backoff_ms > 0 && cur_ms < bo.last_attempt_ms + bo.backoff_ms) continue;

            if (!rt_->resolveAuthorizedPeer(service_, device_.get(), target_dev, std::nullopt).has_value()) {
                continue;
            }

            bo.connecting      = true;
            bo.last_attempt_ms = cur_ms;
            Runtime::HandshakeJob job{true, ithaca::ap::control::Id16{}, target_dev};
            if (async_workers) {
                {
                    std::lock_guard<std::mutex> lk(rt_->worker_mutex);
                    rt_->handshake_jobs.push_back(job);
                }
                rt_->job_cv.notify_one();
            } else {
                auto done = rt_->executeHandshakeJob(*this, job);
                rt_->admitCompletedHandshakeLocked(*this, std::move(done));
                // Pokud jsme v synchronnim pumpOnce rezimu prave otevreli relaci, ihned ji odpumpujeme.
                auto sit = rt_->active_sessions.find(target_dev);
                if (sit != rt_->active_sessions.end() && sit->second.stream) {
                    bool keep = true;
                    (void)rt_->pumpStreamOutbound(*this, *sit->second.stream, target_dev,
                                                  nowSteadyMs(), 64, keep);
                    if (!keep) {
                        sit->second.stream->close();
                        rt_->active_sessions.erase(sit);
                        service_.onPeerDisconnected(target_dev);
                    }
                }
            }
        }
    }
}

size_t IthacaTransportAdapter::activePeerSessionCount() const {
    std::lock_guard<std::mutex> lk(rt_->pump_step_mutex);
    return rt_->active_sessions.size();
}

Status IthacaTransportAdapter::configureGateway(
    std::string_view primary_relay,
    std::optional<crypto::X25519PublicKey> primary_service_key,
    std::optional<ithaca::ap::transport::RelayEndpoint> secondary_relay) {
    config_.primary_relay       = std::string(primary_relay);
    config_.primary_service_key = primary_service_key;
    config_.secondary_relay     = secondary_relay;

    std::optional<RelayEndpointConfig> svc_sec;
    if (secondary_relay.has_value()) {
        RelayEndpointConfig ep;
        ep.host        = secondary_relay->host;
        ep.service_key = secondary_relay->service_key;
        svc_sec        = std::move(ep);
    }
    if (const Status st = service_.setRelayConfig(primary_relay, primary_service_key, svc_sec); !st.ok()) {
        return st;
    }

    if (device_) {
        const bool was_started = device_->status().started;
        if (was_started) {
            disconnect();
        }
        // Znovuotevreme Device s novymi transport options (vcetne rucniho X25519 pinu a secondary_relay),
        // aby se 100 % uplatnila zmena service_public_key i secondary_relay!
        device_.reset();
        ithaca::ap::device::Device::Options opts = buildDeviceOptions(service_, config_);
        auto reopened = ithaca::ap::device::Device::open(std::move(opts));
        if (!reopened.ok()) return reopened.error();
        device_ = reopened.take();

        if (auto app_st = service_.loadAppSettings(); app_st.ok()) {
            device_->setInvisible(app_st.value().is_invisible);
        } else {
            device_->setInvisible(true);
        }
        if (!config_.primary_relay.empty()) {
            if (const Status st = device_->setSetting("relay", config_.primary_relay); !st.ok()) {
                return st;
            }
        }
        (void)syncSelfIdentityFromDevice();
        (void)syncContactPeers();
        if (was_started) {
            return connect();
        }
    }
    return okStatus();
}

Status IthacaTransportAdapter::connect() {
    if (!device_ && !config_.loopback_hooks.has_value()) {
        return makeError(ErrorCode::Io, "IthacaTransportAdapter: device is closed");
    }
    if (device_) {
        const std::string relay = !config_.primary_relay.empty() ? config_.primary_relay : service_.primaryRelay();
        if (!relay.empty()) {
            const auto st = device_->status();
            if (!st.started && st.settings.relay != relay) {
                if (const Status set_st = device_->setSetting("relay", relay); !set_st.ok()) {
                    return set_st;
                }
            }
        }
        (void)syncSelfIdentityFromDevice();
        if (const Status sync_st = syncContactPeers(); !sync_st.ok()) {
            return sync_st;
        }
        if (!config_.loopback_hooks.has_value()) {
            const Status conn_st = device_->connect();
            if (!conn_st.ok()) return conn_st;
            if (device_->status().connected) {
                (void)syncSelfIdentityFromDevice();
                (void)syncAllGroupEdges();
            }
        }
    }
    startPumpWorkers();
    return okStatus();
}

void IthacaTransportAdapter::disconnect() {
    stopPumpWorkers();
    if (device_) {
        device_->disconnect();
    }
}

Status IthacaTransportAdapter::stopAndCloseSessions() {
    stopPumpWorkers();
    if (device_) {
        device_->disconnect();
        device_.reset();
    }
    return okStatus();
}

Status IthacaTransportAdapter::shredProfileDirectory() {
    if (config_.profile_dir.empty()) return okStatus();
    return ChatStoreV2::cryptoShredPathChecked(config_.profile_dir);
}

Status IthacaTransportAdapter::deleteTransportHardwareKeys() {
    if (config_.profile_dir.empty() || config_.allow_software_keys_for_tests) {
        return okStatus();
    }
    auto profile_id_res = crypto::PlatformDeviceKeys::profileIdFromDirectory(config_.profile_dir);
    if (!profile_id_res.ok()) return profile_id_res.error();

    crypto::PlatformDeviceKeys::Options pk_opts;
    pk_opts.service_name            = std::string(kApchatKeychainServiceName);
    pk_opts.account_or_profile_id   = profile_id_res.take();
    pk_opts.metadata_dir            = config_.profile_dir;
    pk_opts.create_if_missing       = false;
    pk_opts.allow_software_fallback = false;
    return crypto::PlatformDeviceKeys::deleteKeys(pk_opts);
}

void IthacaTransportAdapter::wipeProfileAndDisconnect() {
    (void)stopAndCloseSessions();
    (void)shredProfileDirectory();
    (void)deleteTransportHardwareKeys();
}

Status IthacaTransportAdapter::onNetworkChanged() {
    const Status st = service_.onNetworkChanged();
    if (device_) {
        device_->reconnectNow();
    }
    rt_->wakePump();
    return st;
}

Result<CreatedInvite> IthacaTransportAdapter::createInvite(std::string_view display_name, ByteView signed_device_list) {
    (void)syncSelfIdentityFromDevice();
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
    (void)syncSelfIdentityFromDevice();
    std::vector<uint8_t> resolved_box_a(box_a.begin(), box_a.end());
    if (resolved_box_a.empty()) {
        auto parsed = parseInviteCode(code);
        if (!parsed.ok()) return parsed.error();
        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
        auto it = rt_->fetched_box_a.find(parsed.value().handle);
        if (it != rt_->fetched_box_a.end()) {
            resolved_box_a = it->second;
        }
    }

    auto accepted = service_.acceptInvite(code, resolved_box_a, display_name, signed_device_list);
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
    rt_->wakePump();
    return accepted;
}

Result<CompletedInvite> IthacaTransportAdapter::completeInvite(const InviteHandle& handle, ByteView box_b) {
    std::vector<uint8_t> resolved_box_b(box_b.begin(), box_b.end());
    if (resolved_box_b.empty()) {
        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
        auto it = rt_->received_box_b.find(handle);
        if (it != rt_->received_box_b.end()) {
            resolved_box_b = it->second;
        }
    }

    auto completed = service_.completeInvite(handle, resolved_box_b);
    if (!completed.ok()) return completed.error();
    {
        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
        rt_->fetched_box_a.erase(handle);
        rt_->received_box_b.erase(handle);
    }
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
    rt_->wakePump();
    return completed;
}

Status IthacaTransportAdapter::rejectInvite(const InviteHandle& handle) {
    Status dev_st = okStatus();
    if (device_ && device_->status().connected) {
        dev_st = device_->rejectInvite(handle);
    }
    {
        std::lock_guard<std::mutex> ilk(rt_->invite_box_mutex);
        rt_->fetched_box_a.erase(handle);
        rt_->received_box_b.erase(handle);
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
            if (service_.outboundQueueSizeForPeer(session.peerDeviceId()) > 0) {
                item = service_.takeNextOutboundFrameForPeer(session.peerDeviceId(), now_ms, allow_bulk);
            }
            if (!item.has_value()) break;
        }
        if (const Status st = session.send(item->encoded_wire); !st.ok()) {
            return st;
        }
        ++sent;
    }
    return sent;
}

Result<size_t> IthacaTransportAdapter::pumpSessionOutboundForPeer(ithaca::ap::device::Session& session,
                                                                  const DeviceId& peer_device_id,
                                                                  uint64_t now_ms,
                                                                  size_t max_frames) {
    size_t sent = 0;
    for (size_t i = 0; i < max_frames; ++i) {
        const bool allow_bulk = shouldAllowBulkSend(session);
        auto item = service_.takeNextOutboundFrameForPeer(peer_device_id, now_ms, allow_bulk);
        if (!item.has_value()) {
            break;
        }
        if (const Status st = session.send(item->encoded_wire); !st.ok()) {
            (void)service_.enqueueOutboundFrameForPeer(peer_device_id, std::move(item->frame),
                                                       item->blob_is_big);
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
