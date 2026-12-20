// @component apssh_ssh
// @purpose   Server SSH nad proudem: uvodni vymena, prihlaseni povolenim nebo heslem uctu OS, `exec` pres port CommandRunner, zruseni povoleni.
// @depends   ap_events
// @thread    worker
#include <ithaca/apssh/ssh/ssh_server.h>

#include "bridge.h"

#include <ithaca/apssh/ssh/ssh_events.h>

#include <libssh/libssh.h>
#include <libssh/server.h>

#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

namespace ithaca::apssh::ssh {

namespace {


using ap::events::Field;
using Clock = std::chrono::steady_clock;

// Duvod odmitnuti hesla pro log a volajiciho (vycet ssh_failure). Kody overovace, ktere nejsou
// "spatne heslo" a ktere ma volajici znat, projdou; vse ostatni je bad_password.
const char* rejectionReason(const std::string& reason) noexcept {
    for (const char* known : {"account_locked", "password_expired", "account_restricted"}) {
        if (reason == known) return known;
    }
    return "bad_password";
}

uint64_t systemClockMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// Stav jednoho spojeni serveru.
struct Connection {
    const ServerConfig& config;
    ServerReport        report;
    ssh_session         session = nullptr;
    int                 failed_requests = 0;
    uint32_t            next_channel = 0;

    uint64_t now() const { return config.clock_ms ? config.clock_ms() : systemClockMs(); }
    void     pause(int ms) const {
        if (ms <= 0) return;
        if (config.sleep_ms) config.sleep_ms(ms);
        else std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }
    void log(EventId id, std::initializer_list<Field> fields) const {
        if (config.logger != nullptr) (void)ssh::writeEvent(*config.logger, id, fields);
    }
    Field sessionField() const { return Field::bytes(config.session_id); }
    Field peerField() const { return Field::bytes(config.peer_device_id); }

    // Zprava volajicimu pred odpovedi na prihlaseni ("apssh:blocked:<s>", "apssh:unavailable").
    void banner(const std::string& text) const {
        ssh_string value = ssh_string_from_char(text.c_str());
        if (value == nullptr) return;
        (void)ssh_send_issue_banner(session, value);
        ssh_string_free(value);
    }

    bool connected() const { return ssh_is_connected(session) != 0 && (ssh_get_status(session) & (SSH_CLOSED | SSH_CLOSED_ERROR)) == 0; }

    void deny(ssh_message message) {
        ++failed_requests;
        ssh_message_auth_set_methods(message, SSH_AUTH_METHOD_INTERACTIVE);
        ssh_message_reply_default(message);
    }

    // true = dvojice je blokovana (a volajici to dostal vedet).
    bool refuseIfBlocked(ssh_message message) {
        const uint64_t time = now();
        const uint64_t blocked_until = config.access->blockedUntil(config.peer_device_id, config.account, time);
        if (blocked_until == 0) return false;
        log(EventId::SshAuthenticationFailed, {sessionField(), peerField(), Field::text("blocked"), Field::integer(0)});
        banner("apssh:blocked:" + std::to_string((blocked_until - time + 999) / 1000));
        deny(message);
        return true;
    }

    void notifyAuthenticated() {
        report.authenticated = true;
        if (config.on_authenticated) config.on_authenticated();
    }

    void handleNone(ssh_message message) {
        if (config.access->useGrant(config.peer_device_id, now())) {
            log(EventId::SshAuthenticationRequested, {sessionField(), peerField(), Field::text("none")});
            log(EventId::SshAuthenticated, {sessionField(), peerField(), Field::text("grant")});
            ssh_message_auth_reply_success(message, 0);
            notifyAuthenticated();
            return;
        }
        log(EventId::SshAuthenticationRequested, {sessionField(), peerField(), Field::text("keyboard_interactive")});
        // Odpoved na `none` neni neuspesny pokus: volajici se jen pta, co cil chce.
        ssh_message_auth_set_methods(message, SSH_AUTH_METHOD_INTERACTIVE);
        ssh_message_reply_default(message);
    }

    void handleInteractive(ssh_message message) {
        if (config.access->useGrant(config.peer_device_id, now())) {   // povoleni vzniklo jinym spojenim
            log(EventId::SshAuthenticated, {sessionField(), peerField(), Field::text("grant")});
            ssh_message_auth_reply_success(message, 0);
            notifyAuthenticated();
            return;
        }
        if (refuseIfBlocked(message)) return;
        if (ssh_message_auth_kbdint_is_response(message) == 0) {
            // Vyzva podle toho, co cil overuje: vlastni pristupove heslo apssh, nebo heslo uctu.
            const std::string prompt = std::strcmp(config.verifier->adapterName(), "apssh_password") == 0
                                           ? std::string("Access password (set in apssh on this device): ")
                                           : "Password for " + config.account + ": ";
            const char*       prompts[1] = {prompt.c_str()};
            char              echo[1] = {0};
            if (ssh_message_auth_interactive_request(message, "apssh", "", 1, prompts, echo) != SSH_OK) ++failed_requests;
            return;
        }
        if (ssh_userauth_kbdint_getnanswers(session) != 1) {
            deny(message);
            return;
        }
        // Overeni a zapocteni vysledku je pro dvojici jeden krok: soubezna spojeni teze dvojice cekaji,
        // a az prijdou na radu, vidi blokaci od predchozich spatnych hesel.
        const AccessControl::VerificationSlot slot =
            config.access->beginVerification(config.peer_device_id, config.account, now(), config.handshake_timeout_ms);
        if (!slot.started) {
            if (slot.blocked_until_ms != 0) {
                const uint64_t time = now();
                log(EventId::SshAuthenticationFailed, {sessionField(), peerField(), Field::text("blocked"), Field::integer(0)});
                banner("apssh:blocked:" + std::to_string((slot.blocked_until_ms > time ? slot.blocked_until_ms - time + 999 : 999) / 1000));
            }
            deny(message);
            return;
        }
        struct SlotGuard {
            AccessControl&          access;
            const ap::secure::DeviceId& device_id;
            const std::string&      account;
            ~SlotGuard() { access.endVerification(device_id, account); }
        } const guard{*config.access, config.peer_device_id, config.account};
        const char* answer = ssh_userauth_kbdint_getanswer(session, 0);
        const size_t answer_size = answer != nullptr ? std::strlen(answer) : 0;
        // Heslo zije v nasi pameti jen po dobu overeni; kopii v libssh nuluje libssh pri uvolneni odpovedi.
        osauth::VerifyResult verified;
        {
            const crypto::SecretBytes password(crypto::ByteView(reinterpret_cast<const uint8_t*>(answer), answer_size));
            verified = config.verifier->verify(password);
        }
        const uint64_t time = now();
        if (verified.verdict == osauth::Verdict::Accepted) {
            config.access->recordSuccess(config.peer_device_id, config.account);
            config.access->grant(config.peer_device_id, time);
            log(EventId::SshAuthenticated, {sessionField(), peerField(), Field::text("password")});
            log(EventId::AccessGranted, {peerField()});
            ssh_message_auth_reply_success(message, 0);
            report.by_password = true;
            notifyAuthenticated();
            return;
        }
        if (verified.verdict == osauth::Verdict::Unavailable) {
            // Heslo nejde overit (chybi adapter, sluzba systemu): neni to pokus, ale dovnitr se nejde.
            const int left = config.access->attemptsLeft(config.peer_device_id, config.account, time);
            log(EventId::SshAuthenticationFailed, {sessionField(), peerField(), Field::text("policy_denied"), Field::integer(static_cast<uint64_t>(left))});
            banner("apssh:unavailable");
            deny(message);
            return;
        }
        // L-26: Odmitnuti se pocita jako pokus. Podrobny duvod od overovace (account_locked,
        // password_expired, account_restricted) se zapise POUZE do mistniho logu cile; vzdalenemu
        // protejsku se pres SSH banner nikdy neprozradi (dostane jednotne "bad_password").
        const char* const why = rejectionReason(verified.reason);
        const AccessControl::FailureResult failure = config.access->recordFailure(config.peer_device_id, config.account, time);
        log(EventId::SshAuthenticationFailed,
            {sessionField(), peerField(), Field::text(why), Field::integer(static_cast<uint64_t>(failure.attempts_left))});
        if (failure.blocked_until_ms != 0) {
            log(EventId::AccessBlocked, {peerField(), Field::integer(failure.blocked_until_ms / 1000)});
            banner("apssh:blocked:" + std::to_string((failure.blocked_until_ms - time + 999) / 1000));
        }
        pause(config.failure_delay_ms);
        deny(message);
    }

    // Prihlaseni. Ok = volajici je prihlasen.
    Status authenticate() {
        const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(config.authentication_timeout_ms);
        while (!report.authenticated) {
            if (failed_requests >= config.max_failed_requests) return makeError(ErrorCode::VerificationFailed, "the caller did not authenticate");
            ssh_message message = ssh_message_get(session);
            if (message == nullptr) {
                if (!connected()) return makeError(ErrorCode::VerificationFailed, "the caller left before authentication");
                if (Clock::now() >= deadline) return makeError(ErrorCode::Timeout, "the caller did not authenticate in time");
                continue;   // jen vyprsela mez jednoho cekani
            }
            if (ssh_message_type(message) == SSH_REQUEST_AUTH) {
                const int method = ssh_message_subtype(message);
                if (method == SSH_AUTH_METHOD_NONE) handleNone(message);
                else if (method == SSH_AUTH_METHOD_INTERACTIVE) handleInteractive(message);
                else deny(message);
            } else {
                ssh_message_reply_default(message);
            }
            ssh_message_free(message);
            if (Clock::now() >= deadline && !report.authenticated) return makeError(ErrorCode::Timeout, "the caller did not authenticate in time");
        }
        return okStatus();
    }

    // Vystup prikazu do kanalu.
    struct ChannelSink final : process::IByteSink {
        ssh_channel channel = nullptr;
        bool        failed = false;
        void write(std::span<const uint8_t> data, bool is_stderr) {
            if (failed || data.empty()) return;
            const int written = is_stderr ? ssh_channel_write_stderr(channel, data.data(), static_cast<uint32_t>(data.size()))
                                          : ssh_channel_write(channel, data.data(), static_cast<uint32_t>(data.size()));
            if (written == SSH_ERROR) failed = true;
        }
        void onStdoutBytes(std::span<const uint8_t> data) override { write(data, false); }
        void onStderrBytes(std::span<const uint8_t> data) override { write(data, true); }
    };

    void runExec(ssh_channel channel, uint32_t number, const std::string& command) {
        log(EventId::ExecStarted, {sessionField(), Field::integer(number)});
        ++report.commands;
        int exit_status = 126;
        Result<std::unique_ptr<RunningCommand>> started = config.runner->start(command);
        if (!started.ok()) {
            static const char kMessage[] = "apssh: the command could not be started\n";
            (void)ssh_channel_write_stderr(channel, kMessage, sizeof(kMessage) - 1);
        } else {
            RunningCommand& running = *started.value();
            ChannelSink     sink;
            sink.channel = channel;
            bool    input_open = true;
            bool    terminated = false;
            uint8_t buffer[16384];
            // Prichozi pakety zpracovava `event`: cteni kanalu samo po konci vstupu (EOF) pakety
            // necte, a server by se pak nedozvedel, ze volajici kanal zavrel nebo odesel.
            ssh_event event = ssh_event_new();
            if (event != nullptr) (void)ssh_event_add_session(event, session);
            while (running.pump(sink, 10)) {
                if (event != nullptr) (void)ssh_event_dopoll(event, 0);
                if (!terminated && (sink.failed || !connected() || ssh_channel_is_closed(channel) != 0)) {
                    running.terminate();   // volajici odesel: prikaz konci s nim
                    terminated = true;
                    sink.failed = true;
                }
                if (terminated) continue;
                // Vstup od volajiciho (a zaroven zpracovani prichozich paketu SSH).
                for (;;) {
                    const int count = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 0);
                    if (count > 0) {
                        if (input_open && !running.writeInput(std::span<const uint8_t>(buffer, static_cast<size_t>(count))).ok()) {
                            running.closeInput();   // prikaz vstup necte nebo skoncil
                            input_open = false;
                        }
                        continue;
                    }
                    if (input_open && (count == SSH_EOF || ssh_channel_is_eof(channel) != 0)) {
                        running.closeInput();
                        input_open = false;
                    }
                    break;
                }
            }
            if (event != nullptr) {
                (void)ssh_event_remove_session(event, session);
                ssh_event_free(event);
            }
            exit_status = running.exitStatus();
        }
        log(EventId::ExecFinished, {sessionField(), Field::integer(number), Field::integer(static_cast<uint64_t>(exit_status))});
        if (connected() && ssh_channel_is_closed(channel) == 0) {
            (void)ssh_channel_request_send_exit_status(channel, exit_status);
            (void)ssh_channel_send_eof(channel);
            (void)ssh_channel_close(channel);
        }
    }

    // Nova velikost terminalu, ktera prisla behem shellu.
    struct WindowChange {
        process::PtySize size;
        bool             pending = false;
    };

    static uint16_t dimension(int value) { return static_cast<uint16_t>(value < 1 ? 1 : value > 1000 ? 1000 : value); }

    // Zpravy, ktere prijdou behem shellu. libssh je v rezimu zprav radi do fronty (kanalove
    // callbacky tu nevola), proto je behem shellu odebira tahle funkce. 1 = vychozi (odmitava) odpoved.
    static int onShellMessage(ssh_session, ssh_message message, void* userdata) {
        if (ssh_message_type(message) != SSH_REQUEST_CHANNEL || ssh_message_subtype(message) != SSH_CHANNEL_REQUEST_WINDOW_CHANGE) return 1;
        WindowChange& change = *static_cast<WindowChange*>(userdata);
        change.size = {dimension(ssh_message_channel_request_pty_width(message)), dimension(ssh_message_channel_request_pty_height(message))};
        change.pending = true;
        return 0;
    }

    // Interaktivni shell na kanalu, dokud shell neskonci nebo volajici neodejde.
    void runShell(ssh_channel channel, uint32_t number, RunningTerminal& terminal) {
        log(EventId::ExecStarted, {sessionField(), Field::integer(number)});
        ++report.commands;
        ChannelSink sink;
        sink.channel = channel;
        WindowChange change;
        ssh_set_message_callback(session, &Connection::onShellMessage, &change);
        ssh_event event = ssh_event_new();
        if (event != nullptr) (void)ssh_event_add_session(event, session);

        uint8_t buffer[4096];
        size_t  held = 0;      // bajty od volajiciho, ktere terminal jeste neprijal
        size_t  taken = 0;
        bool    terminated = false;
        while (terminal.pump(sink, 10)) {
            if (event != nullptr) (void)ssh_event_dopoll(event, 0);
            if (!terminated && (sink.failed || !connected() || ssh_channel_is_closed(channel) != 0)) {
                terminal.terminate();   // volajici odesel: shell konci s nim
                terminated = true;
                sink.failed = true;
            }
            if (terminated) continue;
            if (taken == held) {
                const int count = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 0);
                taken = 0;
                held = count > 0 ? static_cast<size_t>(count) : 0;
            }
            // Az po cteni: zmena velikosti mohla prijit pred vstupem, ktery se prave precetl.
            if (change.pending) {
                change.pending = false;
                terminal.resize(change.size);
            }
            if (taken < held) {
                const Result<size_t> written = terminal.writeSome(std::span<const uint8_t>(buffer + taken, held - taken));
                taken = written.ok() ? taken + written.value() : held;
            }
        }
        if (event != nullptr) {
            (void)ssh_event_remove_session(event, session);
            ssh_event_free(event);
        }
        ssh_set_message_callback(session, nullptr, nullptr);
        const int exit_status = terminal.exitStatus();
        log(EventId::ExecFinished, {sessionField(), Field::integer(number), Field::integer(static_cast<uint64_t>(exit_status))});
        if (connected() && ssh_channel_is_closed(channel) == 0) {
            (void)ssh_channel_request_send_exit_status(channel, exit_status);
            (void)ssh_channel_send_eof(channel);
            (void)ssh_channel_close(channel);
        }
    }

    // Kanaly prihlaseneho spojeni, dokud volajici neodejde.
    Status serveChannels() {
        ssh_channel             channel = nullptr;
        uint32_t                number = 0;
        bool                    has_pty = false;
        std::string             term;
        process::PtySize        size;
        Clock::time_point       idle_since = Clock::now();
        const auto closeChannel = [&] {
            if (channel == nullptr) return;
            log(EventId::ChannelClosed, {sessionField(), Field::integer(number)});
            ssh_channel_free(channel);
            channel = nullptr;
            has_pty = false;
            idle_since = Clock::now();
        };
        Status result = okStatus();
        for (;;) {
            ssh_message message = ssh_message_get(session);
            if (message == nullptr) {
                if (!connected()) break;   // volajici odesel
                if (channel != nullptr && ssh_channel_is_closed(channel) != 0) closeChannel();
                // Mez plati i pro otevreny kanal bez prikazu: zadost o pty ani odmitnute zadosti (env, ...)
                // ji neobnovuji, takze kanal, na kterem nic nebezi, nedrzi vlakno a misto sluzby navzdy.
                if (Clock::now() - idle_since >= std::chrono::milliseconds(config.idle_timeout_ms)) {
                    result = makeError(ErrorCode::Timeout, "the connection was idle");
                    break;
                }
                continue;
            }
            const int type = ssh_message_type(message);
            const int subtype = ssh_message_subtype(message);
            if (type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_SESSION && channel == nullptr) {
                channel = ssh_message_channel_request_open_reply_accept(message);
                if (channel != nullptr) {
                    number = next_channel++;
                    idle_since = Clock::now();
                    log(EventId::ChannelOpened, {sessionField(), Field::integer(number), Field::text("session")});
                }
            } else if (type == SSH_REQUEST_CHANNEL && subtype == SSH_CHANNEL_REQUEST_EXEC && channel != nullptr) {
                (void)config.access->useGrant(config.peer_device_id, now());
                const char*       text = ssh_message_channel_request_command(message);
                const std::string command = text != nullptr ? text : "";
                ssh_message_channel_request_reply_success(message);
                ssh_message_free(message);
                message = nullptr;
                runExec(channel, number, command);
                closeChannel();
            } else if (type == SSH_REQUEST_CHANNEL && subtype == SSH_CHANNEL_REQUEST_SUBSYSTEM && channel != nullptr) {
                const char* name = ssh_message_channel_request_subsystem(message);
                if (name != nullptr && std::strcmp(name, kAccessEndSubsystem) == 0) {
                    ssh_message_channel_request_reply_success(message);
                    if (config.access->revoke(config.peer_device_id)) {
                        log(EventId::AccessEnded, {peerField(), Field::text("caller_request")});
                    }
                    report.access_ended = true;
                    (void)ssh_channel_request_send_exit_status(channel, 0);
                    (void)ssh_channel_send_eof(channel);
                    (void)ssh_channel_close(channel);
                    closeChannel();
                } else {
                    ssh_message_reply_default(message);   // sftp a dalsi subsystemy zatim ne
                }
            } else if (type == SSH_REQUEST_CHANNEL && subtype == SSH_CHANNEL_REQUEST_PTY && channel != nullptr && !has_pty) {
                const char* name = ssh_message_channel_request_pty_term(message);
                term = name != nullptr ? name : "";
                size = {dimension(ssh_message_channel_request_pty_width(message)), dimension(ssh_message_channel_request_pty_height(message))};
                has_pty = true;
                ssh_message_channel_request_reply_success(message);
            } else if (type == SSH_REQUEST_CHANNEL && subtype == SSH_CHANNEL_REQUEST_SHELL && channel != nullptr && has_pty) {
                (void)config.access->useGrant(config.peer_device_id, now());
                Result<std::unique_ptr<RunningTerminal>> started = config.runner->startTerminal(term, size);
                if (!started.ok()) {
                    ssh_message_reply_default(message);
                } else {
                    ssh_message_channel_request_reply_success(message);
                    ssh_message_free(message);
                    message = nullptr;
                    runShell(channel, number, *started.value());
                    closeChannel();
                }
            } else {
                // shell bez pty, env, presmerovani portu, dalsi kanaly: odmitnuto.
                ssh_message_reply_default(message);
            }
            if (message != nullptr) ssh_message_free(message);
        }
        closeChannel();
        return result;
    }
};

Status sendPreambleReply(ByteStream& stream, uint8_t status, const std::string& key_line) {
    std::vector<uint8_t> reply(detail::kPreambleMagic, detail::kPreambleMagic + detail::kPreambleMagicSize);
    reply.push_back(detail::kPreambleVersion);
    reply.push_back(status);
    reply.push_back(static_cast<uint8_t>(key_line.size() >> 8));
    reply.push_back(static_cast<uint8_t>(key_line.size() & 0xff));
    reply.insert(reply.end(), key_line.begin(), key_line.end());
    return stream.send(reply);
}

ServerReport serve(ByteStream& stream, const ServerConfig& config) {
    Connection connection{config, {}};
    ServerReport& report = connection.report;
    if (config.host_key == nullptr || config.access == nullptr || config.verifier == nullptr || config.account.empty() ||
        (config.allow_exec && config.runner == nullptr) || config.host_key->publicLine().size() > detail::kMaxHostKeyLine) {
        report.status = makeError(ErrorCode::InvalidArgument, "the SSH server configuration is incomplete");
        return report;
    }
    detail::ensureLibssh();

    // 1. Uvodni vymena.
    detail::StreamReader reader(stream);
    std::vector<uint8_t> hello;
    report.status = reader.readExactly(detail::kPreambleMagicSize + 2, config.handshake_timeout_ms, hello);
    if (!report.status.ok()) return report;
    if (std::memcmp(hello.data(), detail::kPreambleMagic, detail::kPreambleMagicSize) != 0) {
        report.status = makeError(ErrorCode::Format, "the caller did not start with the apssh SSH preamble");
        return report;
    }
    if (hello[detail::kPreambleMagicSize] != detail::kPreambleVersion) {
        (void)sendPreambleReply(stream, detail::kPreambleVersionUnsupported, "");
        report.status = makeError(ErrorCode::Unsupported, "the caller uses an unsupported version of SSH in apssh");
        return report;
    }
    if (!config.allow_exec) {
        connection.log(EventId::SshAuthenticationFailed,
                       {connection.sessionField(), connection.peerField(), Field::text("policy_denied"), Field::integer(0)});
        (void)sendPreambleReply(stream, detail::kPreambleRefused, "");
        report.status = makeError(ErrorCode::Unsupported, "remote commands are not allowed on this device");
        return report;
    }
    report.status = sendPreambleReply(stream, detail::kPreambleOk, config.host_key->publicLine());
    if (!report.status.ok()) return report;
    connection.log(EventId::SshStarted, {connection.sessionField(), Field::text("server")});

    // 2. Most a libssh.
    Result<std::unique_ptr<detail::StreamBridge>> bridge = detail::StreamBridge::start(stream, reader.takePending());
    if (!bridge.ok()) {
        report.status = bridge.error();
        return report;
    }
    ssh_bind    bind = ssh_bind_new();
    ssh_session session = ssh_new();
    connection.session = session;
    const auto cleanup = [&] {
        if (session != nullptr) {
            if (ssh_is_connected(session) != 0) ssh_disconnect(session);
            ssh_free(session);
        }
        if (bind != nullptr) ssh_bind_free(bind);
        bridge.value()->finish();
    };
    if (bind == nullptr || session == nullptr) {
        cleanup();
        report.status = makeError(ErrorCode::Internal, "cannot create the SSH server session");
        return report;
    }
    {
        // Soukromy klic jako text ukonceny nulou jen po dobu importu.
        const crypto::SecretBytes& text = config.host_key->privateText();
        std::vector<char>          copy(text.size() + 1, '\0');
        std::memcpy(copy.data(), text.data(), text.size());
        ssh_key   key = nullptr;
        const int imported = ssh_pki_import_privkey_base64(copy.data(), nullptr, nullptr, nullptr, &key);
        crypto::secureZero(copy.data(), copy.size());
        int no = 0;
        (void)ssh_bind_options_set(bind, SSH_BIND_OPTIONS_PROCESS_CONFIG, &no);
        const bool algorithms_set =
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_KEY_EXCHANGE, detail::kKeyExchangeAlgorithms) == SSH_OK &&
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_CIPHERS_C_S, detail::kCipherAlgorithms) == SSH_OK &&
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_CIPHERS_S_C, detail::kCipherAlgorithms) == SSH_OK &&
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HMAC_C_S, detail::kMacAlgorithms) == SSH_OK &&
            ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HMAC_S_C, detail::kMacAlgorithms) == SSH_OK;
        // Klic po uspesnem nastaveni vlastni `bind` (uvolni ho ssh_bind_free).
        if (!algorithms_set || imported != SSH_OK || key == nullptr || ssh_bind_options_set(bind, SSH_BIND_OPTIONS_IMPORT_KEY, key) != SSH_OK) {
            if (key != nullptr && imported == SSH_OK) ssh_key_free(key);
            cleanup();
            report.status = makeError(ErrorCode::Internal, "cannot load the SSH host key");
            return report;
        }
    }
    long timeout_s = config.handshake_timeout_ms / 1000;
    if (timeout_s < 1) timeout_s = 1;
    (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout_s);
    const socket_t socket = static_cast<socket_t>(bridge.value()->takeLibsshSocket());
    if (ssh_bind_accept_fd(bind, session, socket) != SSH_OK) {
        cleanup();
        report.status = makeError(ErrorCode::Io, "cannot attach the SSH server to the stream");
        return report;
    }
    ssh_set_auth_methods(session, SSH_AUTH_METHOD_INTERACTIVE);
    if (ssh_handle_key_exchange(session) != SSH_OK) {
        const std::string detail_text = detail::limitedText(ssh_get_error(session));
        cleanup();
        report.status = makeError(ErrorCode::Io, "SSH key exchange failed: " + detail_text);
        return report;
    }

    // 3. Prihlaseni a kanaly.
    report.status = connection.authenticate();
    if (report.status.ok()) report.status = connection.serveChannels();
    cleanup();
    return report;
}

}  // namespace

ServerReport serveConnection(ByteStream& stream, const ServerConfig& config) {
    ServerReport report = serve(stream, config);
    stream.close();
    return report;
}

}  // namespace ithaca::apssh::ssh
