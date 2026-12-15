// @component apssh_ssh
// @purpose   Klient SSH nad proudem: uvodni vymena, overeni klice hostitele, prihlaseni, `exec` a zruseni povoleni nad libssh.
// @depends   apssh_events
// @thread    worker
#include <ithaca/apssh/ssh/ssh_client.h>

#include "bridge.h"

#include <ithaca/apssh/events/event.h>

#include <libssh/callbacks.h>
#include <libssh/libssh.h>

#include <chrono>
#include <cstring>

namespace ithaca::apssh::ssh {

namespace {

using events::EventId;
using events::Field;
using Clock = std::chrono::steady_clock;

// Zprava cile pred odmitnutim prihlaseni ("apssh:blocked:<s>", "apssh:unavailable"); prazdne = zadna.
std::string takeBanner(ssh_session session) {
    char* text = ssh_get_issue_banner(session);
    if (text == nullptr) return {};
    std::string banner = text;
    ssh_string_free_char(text);
    return banner;
}

// Chyba prihlaseni podle zpravy cile; Ok = zprava zadnou chybu nenese.
Status bannerError(const std::string& banner) {
    static const std::string kBlocked = "apssh:blocked:";
    if (banner.rfind(kBlocked, 0) == 0) {
        std::string seconds = banner.substr(kBlocked.size());
        if (seconds.empty() || seconds.size() > 6 || seconds.find_first_not_of("0123456789") != std::string::npos) seconds = "0";
        return makeError(ErrorCode::Busy, "blocked:" + seconds);
    }
    if (banner.rfind("apssh:unavailable", 0) == 0) return makeError(ErrorCode::Unsupported, "verifier_unavailable");
    // Ucet cile se prihlasit nesmi (zamceny, heslo vyprselo, omezeni prihlaseni): neni to preklep.
    static const std::string kAccount = "apssh:account:";
    if (banner.rfind(kAccount, 0) == 0) {
        const std::string reason = banner.substr(kAccount.size());
        for (const char* known : {"account_locked", "password_expired", "account_restricted"}) {
            if (reason == known) return makeError(ErrorCode::VerificationFailed, reason);
        }
    }
    return okStatus();
}

}  // namespace

struct ClientConnection::Impl {
    ByteStream&                           stream;
    ClientConfig                          config;
    std::unique_ptr<detail::StreamBridge> bridge;
    ssh_session                           session = nullptr;
    bool                                  used_password = false;
    bool                                  closed = false;
    std::string                           fingerprint;
    uint32_t                              next_channel = 0;

    Impl(ByteStream& stream_in, ClientConfig config_in) : stream(stream_in), config(std::move(config_in)) {}
    ~Impl() { shutdown(); }

    void log(EventId id, std::initializer_list<Field> fields) const {
        if (config.logger != nullptr) (void)events::writeEvent(*config.logger, id, fields);
    }
    Field sessionField() const { return Field::bytes(config.session_id); }
    Field peerField() const { return Field::bytes(config.peer_device_id); }

    void shutdown() {
        if (closed) return;
        closed = true;
        if (session != nullptr) {
            // Vzdy ssh_disconnect: po nem libssh nas soket nezavre (zavre ho most, viz bridge.h).
            ssh_disconnect(session);
            ssh_free(session);
            session = nullptr;
        }
        if (bridge != nullptr) bridge->finish();
        stream.close();
    }

    Status sshError(ErrorCode code, const char* what) const {
        return makeError(code, std::string(what) + ": " + detail::limitedText(ssh_get_error(session)));
    }

    // Uvodni vymena: vraci verejny radek klice hostitele.
    Status preamble(std::string& key_line, std::vector<uint8_t>& surplus) {
        std::vector<uint8_t> hello(detail::kPreambleMagic, detail::kPreambleMagic + detail::kPreambleMagicSize);
        hello.push_back(detail::kPreambleVersion);
        hello.push_back(0);   // priznaky (zatim zadne)
        Status sent = stream.send(hello);
        if (!sent.ok()) return sent;
        detail::StreamReader reader(stream);
        std::vector<uint8_t> head;
        Status read = reader.readExactly(detail::kPreambleMagicSize + 4, config.timeout_ms, head);
        if (!read.ok()) return read;
        if (std::memcmp(head.data(), detail::kPreambleMagic, detail::kPreambleMagicSize) != 0) {
            return makeError(ErrorCode::Format, "the target did not answer with the apssh SSH preamble");
        }
        const uint8_t status = head[detail::kPreambleMagicSize + 1];
        if (status == detail::kPreambleRefused) return makeError(ErrorCode::Unsupported, "policy_denied");
        if (head[detail::kPreambleMagicSize] != detail::kPreambleVersion || status != detail::kPreambleOk) {
            return makeError(ErrorCode::Unsupported, "version_unsupported");
        }
        const size_t key_size = (static_cast<size_t>(head[detail::kPreambleMagicSize + 2]) << 8) | head[detail::kPreambleMagicSize + 3];
        if (key_size == 0 || key_size > detail::kMaxHostKeyLine) return makeError(ErrorCode::Format, "the target sent a malformed host key");
        std::vector<uint8_t> key;
        read = reader.readExactly(key_size, config.timeout_ms, key);
        if (!read.ok()) return read;
        key_line.assign(key.begin(), key.end());
        surplus = reader.takePending();
        return okStatus();
    }

    // Klic, kterym se cil prokazal v SSH, musi byt presne ten z uvodni vymeny.
    Status verifyHostKey(const std::string& expected_line) {
        ssh_key key = nullptr;
        if (ssh_get_server_publickey(session, &key) != SSH_OK || key == nullptr) return sshError(ErrorCode::VerificationFailed, "host_key_mismatch");
        char*       base64 = nullptr;
        std::string line;
        if (ssh_pki_export_pubkey_base64(key, &base64) == SSH_OK && base64 != nullptr) {
            line = std::string(ssh_key_type_to_char(ssh_key_type(key))) + " " + base64;
            ssh_string_free_char(base64);
        }
        unsigned char* hash = nullptr;
        size_t         hash_size = 0;
        if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hash_size) == SSH_OK && hash != nullptr) {
            char* text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, hash_size);
            if (text != nullptr) {
                fingerprint = text;
                ssh_string_free_char(text);
            }
            ssh_clean_pubkey_hash(&hash);
        }
        ssh_key_free(key);
        if (line.empty() || line != expected_line) return makeError(ErrorCode::VerificationFailed, "host_key_mismatch");
        return okStatus();
    }

    Status authenticate() {
        int result = ssh_userauth_none(session, nullptr);
        if (result == SSH_AUTH_SUCCESS) {
            log(EventId::SshAuthenticated, {sessionField(), peerField(), Field::text("grant")});
            return okStatus();
        }
        if (result == SSH_AUTH_ERROR) return sshError(ErrorCode::Io, "SSH authentication failed");
        used_password = true;
        for (int attempt = 1; attempt <= config.max_password_attempts; ++attempt) {
            result = ssh_userauth_kbdint(session, nullptr, nullptr);
            if (result == SSH_AUTH_ERROR) return sshError(ErrorCode::Io, "SSH authentication failed");
            if (result == SSH_AUTH_DENIED || result == SSH_AUTH_PARTIAL) {
                const Status told = bannerError(takeBanner(session));
                if (!told.ok()) return told;
                return makeError(ErrorCode::VerificationFailed, "bad_password");
            }
            if (result == SSH_AUTH_SUCCESS) break;   // cil mezitim dal povoleni jinemu spojeni
            // SSH_AUTH_INFO: cil se pta.
            if (ssh_userauth_kbdint_getnprompts(session) != 1) return makeError(ErrorCode::Unsupported, "the target asks for something else than a password");
            if (!config.password) return makeError(ErrorCode::VerificationFailed, "password_required");
            char        echo = 0;
            const char* prompt = ssh_userauth_kbdint_getprompt(session, 0, &echo);
            PasswordRequest request;
            request.prompt = prompt != nullptr ? prompt : "";
            request.attempt = attempt;
            int answered = SSH_ERROR;
            {
                std::optional<crypto::SecretBytes> password = config.password(request);
                if (!password.has_value()) {
                    log(EventId::SshAuthenticationFailed, {sessionField(), peerField(), Field::text("cancelled"), Field::integer(0)});
                    return makeError(ErrorCode::VerificationFailed, "password_required");
                }
                // libssh chce text ukonceny nulou; docasna kopie se hned nuluje (libssh si drzi vlastni
                // a po odeslani ji sama prepise).
                crypto::SecretBytes text(password->size() + 1);
                if (!password->empty()) std::memcpy(text.data(), password->data(), password->size());
                answered = ssh_userauth_kbdint_setanswer(session, 0, reinterpret_cast<const char*>(text.data()));
            }
            if (answered < 0) return sshError(ErrorCode::Io, "SSH authentication failed");
            result = ssh_userauth_kbdint(session, nullptr, nullptr);
            if (result == SSH_AUTH_SUCCESS) break;
            if (result == SSH_AUTH_ERROR) return sshError(ErrorCode::Io, "SSH authentication failed");
            const Status told = bannerError(takeBanner(session));
            if (!told.ok()) return told;
            if (result == SSH_AUTH_INFO) return makeError(ErrorCode::Unsupported, "the target asks for something else than a password");
            if (attempt == config.max_password_attempts) return makeError(ErrorCode::VerificationFailed, "bad_password");
        }
        if (result != SSH_AUTH_SUCCESS) return makeError(ErrorCode::VerificationFailed, "bad_password");
        log(EventId::SshAuthenticated, {sessionField(), peerField(), Field::text("password")});
        return okStatus();
    }

    Status connect() {
        detail::ensureLibssh();
        std::string          key_line;
        std::vector<uint8_t> surplus;
        Status status = preamble(key_line, surplus);
        if (!status.ok()) return status;
        log(EventId::SshStarted, {sessionField(), Field::text("client")});
        // Jen Ed25519: jiny typ klice hostitele cil nema.
        if (key_line.rfind("ssh-ed25519 ", 0) != 0) return makeError(ErrorCode::VerificationFailed, "host_key_mismatch");

        Result<std::unique_ptr<detail::StreamBridge>> started = detail::StreamBridge::start(stream, std::move(surplus));
        if (!started.ok()) return started.error();
        bridge = started.take();
        session = ssh_new();
        if (session == nullptr) return makeError(ErrorCode::Internal, "cannot create the SSH client session");
        int  no = 0;
        long timeout_s = config.timeout_ms / 1000;
        if (timeout_s < 1) timeout_s = 1;
        // Soket zustava mostu (viz bridge.h). libssh 0.12 si z volby SSH_OPTIONS_FD bere jen
        // dolnich 16 bitu popisovace: vetsi hodnotu radeji odmitneme, nez aby psala do ciziho.
        const net::SocketHandle handle = bridge->libsshSocket();
        socket_t socket = static_cast<socket_t>(handle);
        if ((static_cast<uint64_t>(handle) & 0xffffu) != static_cast<uint64_t>(handle)) {
            return makeError(ErrorCode::Internal, "the socket handle is out of the range libssh accepts");
        }
        // Zadna konfigurace ani known_hosts ze systemu; jmeno hostitele a uzivatele jsou jen vypln
        // (cil je urcen relaci, ucet je vzdy ten, pod kterym cil bezi).
        (void)ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &no);
        (void)ssh_options_set(session, SSH_OPTIONS_HOST, "apssh-device");
        (void)ssh_options_set(session, SSH_OPTIONS_USER, "apssh");
        if (ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519") != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_KEY_EXCHANGE, detail::kKeyExchangeAlgorithms) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_CIPHERS_C_S, detail::kCipherAlgorithms) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_CIPHERS_S_C, detail::kCipherAlgorithms) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HMAC_C_S, detail::kMacAlgorithms) != SSH_OK ||
            ssh_options_set(session, SSH_OPTIONS_HMAC_S_C, detail::kMacAlgorithms) != SSH_OK) {
            return makeError(ErrorCode::Internal, "cannot set the SSH algorithms");
        }
        (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout_s);
        if (ssh_options_set(session, SSH_OPTIONS_FD, &socket) != SSH_OK) return makeError(ErrorCode::Internal, "cannot attach the SSH client to the stream");
        if (ssh_connect(session) != SSH_OK) return sshError(ErrorCode::Io, "SSH key exchange failed");
        status = verifyHostKey(key_line);
        if (!status.ok()) return status;
        return authenticate();
    }

    // ---- exec ----
    struct Collector {
        const ExecRequest* request = nullptr;
        ExecResult*        result = nullptr;
    };

    static int onData(ssh_session, ssh_channel, void* data, uint32_t size, int is_stderr, void* userdata) {
        Collector& collector = *static_cast<Collector*>(userdata);
        const std::span<const uint8_t> bytes(static_cast<const uint8_t*>(data), size);
        if (collector.request->on_output) {
            collector.request->on_output(bytes, is_stderr != 0);
        } else {
            // Mez sbiraneho vystupu (oba proudy dohromady): co se nevejde, se zahodi; prikaz bezi dal.
            ExecResult& result = *collector.result;
            size_t      keep = bytes.size();
            if (collector.request->max_output_bytes != 0) {
                const size_t held = result.output.size() + result.error_output.size();
                const size_t room = held < collector.request->max_output_bytes ? collector.request->max_output_bytes - held : 0;
                if (keep > room) {
                    keep = room;
                    result.output_truncated = true;
                }
            }
            std::vector<uint8_t>& target = is_stderr != 0 ? result.error_output : result.output;
            target.insert(target.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(keep));
        }
        return static_cast<int>(size);
    }

    Result<ssh_channel> openChannel() {
        if (closed || session == nullptr) return makeError(ErrorCode::Io, "the SSH connection is closed");
        ssh_channel channel = ssh_channel_new(session);
        if (channel == nullptr) return makeError(ErrorCode::Internal, "cannot create an SSH channel");
        if (ssh_channel_open_session(channel) != SSH_OK) {
            const Status failed = sshError(ErrorCode::Io, "cannot open an SSH channel");
            ssh_channel_free(channel);
            return failed;
        }
        log(EventId::ChannelOpened, {sessionField(), Field::integer(next_channel), Field::text("session")});
        return channel;
    }

    void closeChannel(ssh_channel channel, uint32_t number) {
        if (ssh_is_connected(session) != 0 && ssh_channel_is_closed(channel) == 0) (void)ssh_channel_close(channel);
        ssh_channel_free(channel);
        log(EventId::ChannelClosed, {sessionField(), Field::integer(number)});
    }

    Result<ExecResult> exec(const ExecRequest& request) {
        Result<ssh_channel> opened = openChannel();
        if (!opened.ok()) return opened.error();
        ssh_channel    channel = opened.value();
        const uint32_t number = next_channel++;
        ExecResult     result;
        Collector      collector{&request, &result};
        ssh_channel_callbacks_struct callbacks{};
        callbacks.userdata = &collector;
        callbacks.channel_data_function = &Impl::onData;
        ssh_callbacks_init(&callbacks);
        Status status = okStatus();
        if (ssh_set_channel_callbacks(channel, &callbacks) != SSH_OK) status = makeError(ErrorCode::Internal, "cannot watch the SSH channel");
        if (status.ok() && ssh_channel_request_exec(channel, request.command.c_str()) != SSH_OK) {
            status = ssh_is_connected(session) != 0 ? makeError(ErrorCode::Unsupported, "the target refused the command")
                                                    : sshError(ErrorCode::Io, "the SSH connection failed");
        }
        if (status.ok()) {
            log(EventId::ExecStarted, {sessionField(), Field::integer(number)});
            if (!request.input.empty() &&
                ssh_channel_write(channel, request.input.data(), static_cast<uint32_t>(request.input.size())) == SSH_ERROR) {
                status = sshError(ErrorCode::Io, "cannot send the command input");
            }
            if (status.ok()) (void)ssh_channel_send_eof(channel);
        }
        if (status.ok()) {
            const bool              limited = request.timeout_ms > 0;
            const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(limited ? request.timeout_ms : 0);
            for (;;) {
                // Zpracuje prichozi pakety (data jdou do onData); vraci se po 200 ms nebo na konci vystupu.
                const int polled = ssh_channel_poll_timeout(channel, 200, 0);
                if (polled == SSH_EOF || ssh_channel_is_eof(channel) != 0) break;
                if (polled == SSH_ERROR || ssh_is_connected(session) == 0) {
                    status = sshError(ErrorCode::Io, "the SSH connection failed");
                    break;
                }
                if (limited && Clock::now() >= deadline) {
                    status = makeError(ErrorCode::Timeout, "the command did not finish in time");
                    break;
                }
            }
        }
        if (status.ok()) {
            uint32_t code = 0;
            char*    signal_name = nullptr;
            int      core_dumped = 0;
            // Ceka na navratovy kod (cil ho posila pred koncem vystupu) nebo zavreni kanalu.
            if (ssh_channel_get_exit_state(channel, &code, &signal_name, &core_dumped) == SSH_OK) {
                result.exit_status = static_cast<int>(code);
                if (signal_name != nullptr) {
                    result.exit_signal = signal_name;
                    ssh_string_free_char(signal_name);
                }
            }
            log(EventId::ExecFinished,
                {sessionField(), Field::integer(number), Field::integer(result.exit_status < 0 ? 255u : static_cast<uint64_t>(result.exit_status))});
        }
        (void)ssh_remove_channel_callbacks(channel, &callbacks);
        closeChannel(channel, number);
        if (!status.ok()) {
            if (status.code == ErrorCode::Timeout || status.code == ErrorCode::Io) shutdown();   // prikaz na cili konci se spojenim
            return status;
        }
        return result;
    }

    static int onShellData(ssh_session, ssh_channel, void* data, uint32_t size, int, void* userdata) {
        const ShellRequest& request = *static_cast<const ShellRequest*>(userdata);
        if (request.on_output) request.on_output(std::span<const uint8_t>(static_cast<const uint8_t*>(data), size));
        return static_cast<int>(size);
    }

    Result<ShellResult> shell(const ShellRequest& request) {
        Result<ssh_channel> opened = openChannel();
        if (!opened.ok()) return opened.error();
        ssh_channel    channel = opened.value();
        const uint32_t number = next_channel++;
        ShellResult    result;
        ssh_channel_callbacks_struct callbacks{};
        callbacks.userdata = const_cast<ShellRequest*>(&request);
        callbacks.channel_data_function = &Impl::onShellData;
        ssh_callbacks_init(&callbacks);
        const auto refused = [&] {
            return ssh_is_connected(session) != 0 ? makeError(ErrorCode::Unsupported, "the target refused the terminal")
                                                  : sshError(ErrorCode::Io, "the SSH connection failed");
        };
        Status           status = okStatus();
        process::PtySize size = request.size;
        if (ssh_set_channel_callbacks(channel, &callbacks) != SSH_OK) status = makeError(ErrorCode::Internal, "cannot watch the SSH channel");
        if (status.ok() && ssh_channel_request_pty_size(channel, request.term.c_str(), size.columns, size.rows) != SSH_OK) status = refused();
        if (status.ok() && ssh_channel_request_shell(channel) != SSH_OK) status = refused();
        if (status.ok()) {
            log(EventId::ExecStarted, {sessionField(), Field::integer(number)});
            std::vector<uint8_t> input;
            for (;;) {
                const int polled = ssh_channel_poll_timeout(channel, 10, 0);
                if (polled == SSH_EOF || ssh_channel_is_eof(channel) != 0) break;
                if (polled == SSH_ERROR || ssh_is_connected(session) == 0) {
                    status = sshError(ErrorCode::Io, "the SSH connection failed");
                    break;
                }
                if (request.current_size) {
                    const process::PtySize now = request.current_size();
                    if (now.columns != size.columns || now.rows != size.rows) {
                        size = now;
                        (void)ssh_channel_change_pty_size(channel, size.columns, size.rows);
                    }
                }
                if (request.read_input) {
                    input.clear();
                    if (!request.read_input(input)) {
                        result.disconnected = true;
                        break;
                    }
                    if (!input.empty() && ssh_channel_write(channel, input.data(), static_cast<uint32_t>(input.size())) == SSH_ERROR) {
                        status = sshError(ErrorCode::Io, "cannot send the terminal input");
                        break;
                    }
                }
            }
        }
        if (status.ok() && !result.disconnected) {
            uint32_t code = 0;
            char*    signal_name = nullptr;
            int      core_dumped = 0;
            if (ssh_channel_get_exit_state(channel, &code, &signal_name, &core_dumped) == SSH_OK) {
                result.exit_status = static_cast<int>(code);
                if (signal_name != nullptr) {
                    result.exit_signal = signal_name;
                    ssh_string_free_char(signal_name);
                }
            }
            log(EventId::ExecFinished,
                {sessionField(), Field::integer(number), Field::integer(result.exit_status < 0 ? 255u : static_cast<uint64_t>(result.exit_status))});
        }
        (void)ssh_remove_channel_callbacks(channel, &callbacks);
        closeChannel(channel, number);
        if (!status.ok()) {
            if (status.code == ErrorCode::Io) shutdown();
            return status;
        }
        return result;
    }

    Status endAccess() {
        Result<ssh_channel> opened = openChannel();
        if (!opened.ok()) return opened.error();
        ssh_channel    channel = opened.value();
        const uint32_t number = next_channel++;
        Status         status = okStatus();
        if (ssh_channel_request_subsystem(channel, kAccessEndSubsystemName) != SSH_OK) {
            status = ssh_is_connected(session) != 0 ? makeError(ErrorCode::Unsupported, "the target refused to end the access")
                                                    : sshError(ErrorCode::Io, "the SSH connection failed");
        }
        closeChannel(channel, number);
        return status;
    }

    static constexpr const char* kAccessEndSubsystemName = "access-end@apssh";
};

ClientConnection::ClientConnection(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

ClientConnection::~ClientConnection() = default;

Result<std::unique_ptr<ClientConnection>> ClientConnection::open(ByteStream& stream, ClientConfig config) {
    if (config.timeout_ms <= 0 || config.max_password_attempts < 1) return makeError(ErrorCode::InvalidArgument, "the SSH client configuration is invalid");
    auto         impl = std::make_unique<Impl>(stream, std::move(config));
    const Status connected = impl->connect();
    if (!connected.ok()) {
        impl->shutdown();
        return connected;
    }
    return std::unique_ptr<ClientConnection>(new ClientConnection(std::move(impl)));
}

bool ClientConnection::usedPassword() const noexcept { return impl_->used_password; }

const std::string& ClientConnection::hostKeyFingerprint() const noexcept { return impl_->fingerprint; }

Result<ExecResult> ClientConnection::exec(const ExecRequest& request) { return impl_->exec(request); }

Result<ShellResult> ClientConnection::shell(const ShellRequest& request) { return impl_->shell(request); }

Status ClientConnection::endAccess() { return impl_->endAccess(); }

void ClientConnection::close() { impl_->shutdown(); }

}  // namespace ithaca::apssh::ssh
