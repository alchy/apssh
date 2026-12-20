// @component apssh_access
// @purpose   Sluzba vzdaleneho pristupu (klic hostitele a pokusy v profilu, vlakno na prichozi relaci, okamzite odvolani relaci pri zmene seznamu zarizeni uctu) a spojeni volajiciho nad relaci fasady.
// @depends   io, util, apssh_ssh, ap_events
// @thread    any
#include <ithaca/apssh/access/remote_access.h>

#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/apssh/ssh/host_key.h>
#include <ithaca/apssh/ssh/ssh_events.h>
#include <ithaca/apssh/ssh/ssh_server.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/io/vfs.h>
#include <ithaca/util/utf8_path.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <list>
#include <mutex>
#include <thread>

namespace ithaca::apssh::access {

namespace {

uint64_t nowMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

std::string profileFile(const std::string& directory, const char* name) {
    return util::u8str(util::u8path(directory) / name);
}

// Relace fasady jako proud bajtu pro SSH.
class SessionStream final : public ssh::ByteStream {
public:
    explicit SessionStream(ap::device::Session& session) : session_(session) {}
    Status send(std::span<const uint8_t> data) override { return session_.send(data); }
    Received receive(int timeout_ms) override {
        ap::device::Session::Received got = session_.receive(timeout_ms);
        Received out;
        out.data = std::move(got.data);
        out.closed = got.closed;
        return out;
    }
    void close() override { session_.close(); }

private:
    ap::device::Session& session_;
};

}  // namespace

// ---- AccessService ------------------------------------------------------------------------------------

struct AccessService::Impl {
    // Jedna obsluhovana relace.
    struct Connection {
        std::unique_ptr<ap::device::Session> session;
        std::unique_ptr<ssh::ByteStream>     stream;
        ap::secure::DeviceId                 peer{};
        ap::control::Id16                    session_id{};
        std::thread                          thread;
        std::atomic<bool>                    done{false};
    };

    Options                                    options;
    ap::device::Device*                        device = nullptr;
    log::Logger*                               logger = nullptr;
    std::string                                directory;
    std::string                                account;
    std::optional<ssh::HostKey>                host_key;
    ssh::AccessControl                         access;
    std::shared_ptr<osauth::PasswordVerifier>  verifier;
    std::shared_ptr<ssh::CommandRunner>        runner;
    bool                                       verifier_available = false;

    mutable std::mutex                         mutex;        // connections, allow_exec, stopping, callback_registered
    std::list<std::unique_ptr<Connection>>     connections;
    bool                                       allow_exec = false;
    bool                                       stopping = false;
    bool                                       callback_registered = false;
    std::mutex                                 store_mutex;  // zapis souboru pokusu

    explicit Impl(Options options_in) : options(std::move(options_in)), access(options.limits) {}

    void storeAttempts() {
        const std::lock_guard<std::mutex> lock(store_mutex);
        const std::string state = access.exportState(nowMs());
        const Status written = io::writePrivateFile(
            profileFile(directory, kAttemptsFile), std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(state.data()), state.size()));
        if (!written.ok() && logger != nullptr) {
            logger->log("apssh.access", log::Severity::Warning, "cannot store the password attempts: %s", errorText(written).c_str());
        }
    }

    // Pripoji vlakna dokoncenych relaci (pod zamkem `mutex`).
    void reapLocked() {
        for (auto it = connections.begin(); it != connections.end();) {
            if ((*it)->done.load()) {
                if ((*it)->thread.joinable()) (*it)->thread.join();
                it = connections.erase(it);
            } else {
                ++it;
            }
        }
    }

    void run(Connection& connection, bool allow) {
        const Status opened =
            connection.session != nullptr ? connection.session->waitOpen(options.open_timeout_ms) : okStatus();
        if (opened.ok()) {
            ssh::ServerConfig config;
            config.host_key = &*host_key;
            config.access = &access;
            config.verifier = verifier.get();
            config.allow_exec = allow;
            config.runner = runner.get();
            config.peer_device_id = connection.peer;
            config.session_id = connection.session_id;
            config.account = account;
            config.logger = logger;
            config.handshake_timeout_ms = options.open_timeout_ms;
            config.failure_delay_ms = options.failure_delay_ms;
            (void)ssh::serveConnection(*connection.stream, config);
        }
        if (connection.session != nullptr) {
            connection.session->close();
        } else if (connection.stream != nullptr) {
            connection.stream->close();
        }
        // Relaci hned uvolnit: dokud objekt zije, fasada ji vede v Device::sessions(). Pod zamkem,
        // protoze closePeer(), pruneToAccountDevices() a shutdown() sahaji na `stream` jinych vlaken.
        const std::lock_guard<std::mutex> lock(mutex);
        connection.stream.reset();
        connection.session.reset();
        connection.done.store(true);
    }

    size_t closePeer(const ap::secure::DeviceId* peer) {
        const std::lock_guard<std::mutex> lock(mutex);
        size_t closed = 0;
        for (const auto& connection : connections) {
            if (connection->done.load() || connection->stream == nullptr ||
                (peer != nullptr && connection->peer != *peer)) {
                continue;
            }
            connection->stream->close();
            ++closed;
        }
        return closed;
    }

    Status startConnectionLocked(std::unique_ptr<Connection> connection) {
        reapLocked();
        if (stopping || connections.size() >= options.max_connections) {
            if (connection->session != nullptr) connection->session->close();
            else if (connection->stream != nullptr) connection->stream->close();
            return makeError(ErrorCode::Busy, "too many remote access sessions");
        }
        Connection* raw = connection.get();
        Impl*       self = this;
        const bool  allow = allow_exec;
        try {
            connection->thread = std::thread([self, raw, allow] { self->run(*raw, allow); });
        } catch (const std::exception&) {
            if (connection->session != nullptr) connection->session->close();
            else if (connection->stream != nullptr) connection->stream->close();
            return makeError(ErrorCode::Io, "cannot start the thread of the remote access session");
        }
        connections.push_back(std::move(connection));
        return okStatus();
    }
};

bool AccessPassword::set(crypto::SecretBytes password) {
    if (password.empty() || password.size() > kAccessPasswordMaxBytes ||
        std::memchr(password.data(), 0, password.size()) != nullptr) {
        return false;
    }
    size_t characters = 0;
    for (size_t index = 0; index < password.size(); ++index) {
        if ((password.data()[index] & 0xC0u) != 0x80u) ++characters;   // pocet kodovych bodu UTF-8
    }
    if (characters < kAccessPasswordMin) return false;
    const std::lock_guard<std::mutex> lock(mutex_);
    password_ = std::move(password);
    return true;
}

bool AccessPassword::isSet() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return !password_.empty();
}

osauth::VerifyResult AccessPassword::verify(const crypto::SecretBytes& password) {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (password_.empty()) return {osauth::Verdict::Unavailable, "no_adapter"};
    if (crypto::constantTimeEqual(password.view(), password_.view())) return {osauth::Verdict::Accepted, "ok"};
    return {osauth::Verdict::Rejected, "bad_password"};
}

AccessService::AccessService(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

AccessService::~AccessService() { shutdown(); }

Result<std::unique_ptr<AccessService>> AccessService::open(ap::device::Device& device, Options options) {
    auto impl = std::make_unique<Impl>(std::move(options));
    impl->device = &device;
    impl->logger = device.logger();
    impl->directory = device.status().directory;
    impl->allow_exec = impl->options.allow_exec;

    Result<osauth::Account> account = osauth::currentAccount();
    if (!account.ok()) return makeError(ErrorCode::Internal, "cannot find the account of the process: " + account.error().message);
    impl->account = account.value().qualifiedName();

    // Klic hostitele: nacist, nebo pri prvnim otevreni vytvorit a ulozit jako soukromy soubor.
    const std::string key_path = profileFile(impl->directory, kHostKeyFile);
    std::error_code   ignored;
    if (std::filesystem::exists(util::u8path(key_path), ignored)) {
        Result<std::vector<uint8_t>> content = io::readAll(io::nativeVfs(), key_path, 16384);
        if (!content.ok()) return content.error();
        Result<ssh::HostKey> loaded = ssh::HostKey::fromPrivateText(crypto::SecretBytes(crypto::ByteView(content.value())));
        crypto::secureZero(content.value().data(), content.value().size());
        if (!loaded.ok()) return makeError(ErrorCode::Format, "the SSH host key in the profile is damaged (" + std::string(kHostKeyFile) + ")");
        impl->host_key.emplace(loaded.take());
    } else {
        Result<ssh::HostKey> made = ssh::HostKey::generate();
        if (!made.ok()) return made.error();
        const Status written = io::writePrivateFile(key_path, made.value().privateText().view());
        if (!written.ok()) return written;
        impl->host_key.emplace(made.take());
    }

    // Stav pokusu: poskozeny soubor se nahradi prazdnym stavem (blokace je ochrana, ne tajemstvi).
    const std::string attempts_path = profileFile(impl->directory, kAttemptsFile);
    if (std::filesystem::exists(util::u8path(attempts_path), ignored)) {
        Result<std::string> state = io::readText(io::nativeVfs(), attempts_path, 1u << 20);
        if (!state.ok() || !impl->access.importState(state.value(), nowMs()).ok()) {
            if (impl->logger != nullptr) impl->logger->log("apssh.access", log::Severity::Warning, "the stored password attempts are unreadable and were reset");
        }
    }
    Impl* raw = impl.get();
    impl->access.setChangeHandler([raw] { raw->storeAttempts(); });

    impl->verifier = impl->options.verifier;
    if (impl->verifier == nullptr) {
        impl->verifier = std::shared_ptr<osauth::PasswordVerifier>(osauth::systemPasswordVerifier());
        impl->verifier_available = osauth::systemPasswordVerifierAvailable();
    } else {
        impl->verifier_available = true;
    }
    impl->runner = impl->options.runner;
    if (impl->runner == nullptr) impl->runner = std::shared_ptr<ssh::CommandRunner>(ssh::shellCommandRunner());
    impl->callback_registered = true;

    std::unique_ptr<AccessService> service(new AccessService(std::move(impl)));
    AccessService* self = service.get();
    device.setRevocationCallback([self, dev = &device](const std::vector<ap::control::DeviceId>& revoked) {
        const ap::device::DeviceStatus st = dev->status();
        const bool self_revoked = std::find(revoked.begin(), revoked.end(), st.device_id) != revoked.end();
        if (st.registration != ap::profile::RegistrationState::Registered || self_revoked) {
            (void)self->pruneToAccountDevices({});
            return;
        }
        const std::vector<ap::device::DeviceRecord> records = dev->devices();
        std::vector<ap::secure::DeviceId> remaining;
        remaining.reserve(records.size());
        for (const ap::device::DeviceRecord& record : records) {
            if (std::find(revoked.begin(), revoked.end(), record.device_id) == revoked.end()) {
                remaining.push_back(record.device_id);
            }
        }
        (void)self->pruneToAccountDevices(remaining);
    });
    return service;
}

AccessService::Info AccessService::info() const {
    Info info;
    info.account = impl_->account;
    info.host_key_fingerprint = impl_->host_key->fingerprint();
    info.verifier = impl_->verifier->adapterName();
    info.verifier_available = impl_->verifier_available;
    info.verifier_test_only = impl_->verifier->testOnly();
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    info.allow_exec = impl_->allow_exec;
    for (const auto& connection : impl_->connections) {
        if (!connection->done.load()) ++info.connections;
    }
    return info;
}

void AccessService::setAllowExec(bool allow) {
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->allow_exec = allow;
    }
    // Vypnuti plati i pro to, co uz bezi: povoleni zmizi (po novem zapnuti chce cil heslo) a
    // otevrena spojeni se zavrou - jinak by bezici relace SSH pokracovala s puvodnim `allow`.
    if (!allow) (void)revokeAll();
}

Status AccessService::serve(std::unique_ptr<ap::device::Session> session) {
    if (session == nullptr || session->application() != kApplication) {
        return makeError(ErrorCode::InvalidArgument, "the session is not a remote access session");
    }
    // Defense-in-depth: vzdaleny pristup patri vyhradne zarizenim z vlastniho podepsaneho seznamu uctu.
    const ap::secure::DeviceId peer_id = session->peerDeviceId();
    const std::vector<ap::device::DeviceRecord> own_devices = impl_->device->devices();
    bool is_own_device = false;
    for (const ap::device::DeviceRecord& record : own_devices) {
        if (record.device_id == peer_id) {
            is_own_device = true;
            break;
        }
    }
    if (!is_own_device) {
        session->close();
        return makeError(ErrorCode::VerificationFailed, "the peer device is not in the signed device list of this account");
    }
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    auto connection = std::make_unique<Impl::Connection>();
    connection->peer = session->peerDeviceId();
    connection->session_id = session->sessionId();
    connection->session = std::move(session);
    connection->stream = std::make_unique<SessionStream>(*connection->session);
    return impl_->startConnectionLocked(std::move(connection));
}

Status AccessService::serveStream(std::unique_ptr<ssh::ByteStream> stream, const ap::secure::DeviceId& peer_device_id,
                                  const ap::control::Id16& session_id) {
    if (stream == nullptr) {
        return makeError(ErrorCode::InvalidArgument, "stream must not be null");
    }
    const std::lock_guard<std::mutex> lock(impl_->mutex);
    auto connection = std::make_unique<Impl::Connection>();
    connection->peer = peer_device_id;
    connection->session_id = session_id;
    connection->stream = std::move(stream);
    return impl_->startConnectionLocked(std::move(connection));
}

std::vector<AccessService::Grant> AccessService::grants() const {
    std::vector<Grant> result;
    for (const ssh::AccessControl::Grant& grant : impl_->access.grants()) result.push_back(Grant{grant.device_id, grant.granted_at_ms});
    return result;
}

bool AccessService::revoke(const ap::secure::DeviceId& device_id) {
    const bool revoked = impl_->access.revoke(device_id);
    if (revoked && impl_->logger != nullptr) {
        (void)ssh::writeEvent(*impl_->logger, ssh::EventId::AccessEnded,
                                 {ap::events::Field::bytes(device_id), ap::events::Field::text("local_revoke")});
    }
    (void)impl_->closePeer(&device_id);
    return revoked;
}

size_t AccessService::revokeAll() {
    const std::vector<ssh::AccessControl::Grant> all = impl_->access.grants();
    size_t count = 0;
    for (const ssh::AccessControl::Grant& grant : all) {
        if (revoke(grant.device_id)) ++count;
    }
    (void)impl_->closePeer(nullptr);
    return count;
}

size_t AccessService::pruneToAccountDevices(std::span<const ap::secure::DeviceId> remaining) {
    if (remaining.empty()) {
        return revokeAll();
    }
    const auto isRemaining = [&](const ap::secure::DeviceId& id) {
        return std::find(remaining.begin(), remaining.end(), id) != remaining.end();
    };

    std::vector<ap::secure::DeviceId> pruned_peers;
    const auto markPruned = [&](const ap::secure::DeviceId& id) {
        if (std::find(pruned_peers.begin(), pruned_peers.end(), id) == pruned_peers.end()) {
            pruned_peers.push_back(id);
        }
    };

    // 1. Odvolat vsechna povoleni pro zarizeni, ktera v `remaining` chybi.
    const std::vector<ssh::AccessControl::Grant> current_grants = impl_->access.grants();
    for (const ssh::AccessControl::Grant& grant : current_grants) {
        if (!isRemaining(grant.device_id)) {
            if (impl_->access.revoke(grant.device_id)) {
                markPruned(grant.device_id);
                if (impl_->logger != nullptr) {
                    (void)ssh::writeEvent(*impl_->logger, ssh::EventId::AccessEnded,
                                          {ap::events::Field::bytes(grant.device_id),
                                           ap::events::Field::text("account_revoked")});
                }
            }
        }
    }

    // 2. Zavrit vsechna ziva spojeni pro zarizeni, ktera v `remaining` chybi.
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        for (const auto& connection : impl_->connections) {
            if (connection->done.load() || connection->stream == nullptr) continue;
            if (!isRemaining(connection->peer)) {
                connection->stream->close();
                markPruned(connection->peer);
            }
        }
    }
    return pruned_peers.size();
}

void AccessService::shutdown() {
    bool unregister = false;
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        if (impl_->callback_registered) {
            impl_->callback_registered = false;
            unregister = true;
        }
    }
    // Odregistrovat callback na `device` jeste pred cekanim na vlakna relaci.
    if (unregister && impl_->device != nullptr) {
        impl_->device->setRevocationCallback({});
    }

    std::list<std::unique_ptr<Impl::Connection>> closing;
    {
        const std::lock_guard<std::mutex> lock(impl_->mutex);
        impl_->stopping = true;
        for (const auto& connection : impl_->connections) {
            if (!connection->done.load() && connection->stream != nullptr) {
                connection->stream->close();
            }
        }
        closing.swap(impl_->connections);
    }
    for (const auto& connection : closing) {
        if (connection->thread.joinable()) connection->thread.join();
    }
}

// ---- Volajici -----------------------------------------------------------------------------------------

struct RemoteConnection::Impl {
    std::unique_ptr<ap::device::Session>   session;
    std::unique_ptr<SessionStream>         stream;
    std::unique_ptr<ssh::ClientConnection> client;
};

RemoteConnection::RemoteConnection(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

RemoteConnection::~RemoteConnection() { close(); }

Result<std::unique_ptr<RemoteConnection>> RemoteConnection::open(ap::device::Device& device, const ap::secure::DeviceId& target,
                                                                const ConnectOptions& options) {
    Result<std::unique_ptr<ap::device::Session>> session = device.connectTo(target, kApplication, options.timeout_ms);
    if (!session.ok()) return session.error();
    auto impl = std::make_unique<Impl>();
    impl->session = session.take();
    const Status opened = impl->session->waitOpen(options.timeout_ms);
    if (!opened.ok()) {
        impl->session->close();
        return opened;
    }
    impl->stream = std::make_unique<SessionStream>(*impl->session);
    ssh::ClientConfig config;
    config.peer_device_id = target;
    config.session_id = impl->session->sessionId();
    config.logger = device.logger();
    config.password = options.password;
    config.timeout_ms = options.timeout_ms;
    config.max_password_attempts = options.max_password_attempts;
    Result<std::unique_ptr<ssh::ClientConnection>> client = ssh::ClientConnection::open(*impl->stream, std::move(config));
    if (!client.ok()) {
        impl->session->close();
        return client.error();
    }
    impl->client = client.take();
    return std::unique_ptr<RemoteConnection>(new RemoteConnection(std::move(impl)));
}

ssh::ClientConnection& RemoteConnection::ssh() noexcept { return *impl_->client; }

void RemoteConnection::close() {
    if (impl_->client != nullptr) impl_->client->close();
    if (impl_->session != nullptr) impl_->session->close();
}

Result<ExecOutcome> exec(ap::device::Device& device, const ap::secure::DeviceId& target, const ssh::ExecRequest& request,
                         const ConnectOptions& options) {
    Result<std::unique_ptr<RemoteConnection>> connection = RemoteConnection::open(device, target, options);
    if (!connection.ok()) return connection.error();
    ExecOutcome outcome;
    outcome.used_password = connection.value()->ssh().usedPassword();
    outcome.host_key_fingerprint = connection.value()->ssh().hostKeyFingerprint();
    Result<ssh::ExecResult> result = connection.value()->ssh().exec(request);
    connection.value()->close();
    if (!result.ok()) return result.error();
    outcome.result = result.take();
    return outcome;
}

Status endAccess(ap::device::Device& device, const ap::secure::DeviceId& target, int timeout_ms) {
    ConnectOptions options;
    options.timeout_ms = timeout_ms;
    Result<std::unique_ptr<RemoteConnection>> connection = RemoteConnection::open(device, target, options);
    if (!connection.ok()) {
        // Cil chce heslo = povoleni neexistuje, neni co rusit.
        if (connection.error().code == ErrorCode::VerificationFailed && connection.error().message == "password_required") return okStatus();
        return connection.error();
    }
    const Status ended = connection.value()->ssh().endAccess();
    connection.value()->close();
    return ended;
}

}  // namespace ithaca::apssh::access
