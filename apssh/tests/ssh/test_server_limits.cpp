// @component apssh_ssh-tests
// @purpose   Test mezi serveru SSH: soubezna spatna hesla teze dvojice nepreskoci limit pokusu, duvod odmitnuti od overovace (zamceny ucet) dojde volajicimu a do logu, otevreny kanal bez prikazu skonci po mezi necinnosti.
// @depends   -
//
// Posledni test mluvi s cilem primo pres libssh (kanal bez exec klient knihovny neumi otevrit) a
// pouziva vnitrni most src/apssh/ssh/bridge.h.
#include <doctest.h>

#include "ssh_test_util.h"

#include "../../../src/apssh/ssh/bridge.h"

#include <libssh/libssh.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace ithaca;
using namespace ithaca::apssh;
using apssh_test::callerConfig;
using apssh_test::Link;
using apssh_test::Target;

namespace {

using Clock = std::chrono::steady_clock;

// Overovac, ktery kazde heslo odmitne s danym duvodem; overeni trva `delay_ms` (jako system).
class RejectingVerifier final : public osauth::PasswordVerifier {
public:
    RejectingVerifier(std::string reason, int delay_ms) : reason_(std::move(reason)), delay_ms_(delay_ms) {}
    const char* adapterName() const noexcept override { return "test"; }
    bool        testOnly() const noexcept override { return true; }
    osauth::VerifyResult verify(const crypto::SecretBytes&) override {
        const int running = running_.fetch_add(1) + 1;
        int       seen = most_parallel_.load();
        while (running > seen && !most_parallel_.compare_exchange_weak(seen, running)) {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms_));
        running_.fetch_sub(1);
        calls_.fetch_add(1);
        return {osauth::Verdict::Rejected, reason_};
    }
    int calls() const { return calls_.load(); }
    int mostParallel() const { return most_parallel_.load(); }

private:
    std::string      reason_;
    int              delay_ms_;
    std::atomic<int> calls_{0};
    std::atomic<int> running_{0};
    std::atomic<int> most_parallel_{0};
};

}  // namespace

TEST_CASE("ssh: soubezna spatna hesla teze dvojice se overuji jedno po druhem - limit tri pokusu plati") {
    Target            target;
    RejectingVerifier slow("bad_password", 200);
    target.custom_verifier = &slow;
    constexpr int kParallel = 6;
    std::vector<std::unique_ptr<Link>> links;
    for (int index = 0; index < kParallel; ++index) links.push_back(std::make_unique<Link>(target));
    std::vector<Status>      results(kParallel, okStatus());
    std::vector<std::thread> callers;
    for (int index = 0; index < kParallel; ++index) {
        callers.emplace_back([&, index] {
            ssh::ClientConfig config = callerConfig("spatne-heslo");
            config.max_password_attempts = 1;
            auto connection = ssh::ClientConnection::open(links[static_cast<size_t>(index)]->callerStream(), std::move(config));
            results[static_cast<size_t>(index)] = connection.ok() ? okStatus() : Status(connection.error());
        });
    }
    for (std::thread& caller : callers) caller.join();
    for (auto& link : links) link->waitServer();

    // Bez serializace by vsech sest spojeni proslo kontrolou blokace a overovac by bezel sestkrat.
    CHECK(slow.calls() == 3);
    CHECK(slow.mostParallel() == 1);
    int bad = 0;
    int blocked = 0;
    for (const Status& result : results) {
        REQUIRE_FALSE(result.ok());
        if (result.message == "bad_password") ++bad;
        if (result.code == ErrorCode::Busy && result.message.rfind("blocked:", 0) == 0) ++blocked;
    }
    CHECK(bad == 2);
    CHECK(blocked == kParallel - 2);
    CHECK(target.access.blockedUntil(target.caller_id, "ucet", target.clock_ms.load()) != 0);
}

TEST_CASE("ssh: zamceny ucet cile neni spatne heslo - volajici i log dostanou duvod; pocita se jako pokus") {
    for (const char* reason : {"account_locked", "password_expired", "account_restricted"}) {
        CAPTURE(reason);
        Target            target;
        RejectingVerifier locked(reason, 0);
        target.custom_verifier = &locked;
        Link link(target);
        ssh::ClientConfig config = callerConfig(apssh_test::kTestPassword);
        config.max_password_attempts = 3;
        auto connection = ssh::ClientConnection::open(link.callerStream(), std::move(config));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().code == ErrorCode::VerificationFailed);
        CHECK(connection.error().message == reason);
        link.waitServer();
        CHECK(locked.calls() == 1);   // volajici neopakuje heslo, ktere by stejne neproslo
        CHECK(target.access.attemptsLeft(target.caller_id, "ucet", target.clock_ms.load()) == 2);
        bool logged = false;
        for (const apssh_test::LoggedEvent& event : target.log.events) {
            if (event.message.find("ssh_authentication_failed") != std::string::npos && event.message.find(reason) != std::string::npos) logged = true;
        }
        CHECK(logged);
    }
}

TEST_CASE("ssh: otevreny kanal bez prikazu skonci po mezi necinnosti; odmitnute zadosti mez neobnovuji") {
    Target target;
    target.access.grant(target.caller_id, 1);   // prihlaseni metodou none
    target.idle_timeout_ms = 400;
    // Cil ceka na dalsi zpravu SSH nejdele handshake_timeout_ms (pak kontroluje mez necinnosti).
    target.handshake_timeout_ms = 3000;
    Link                 link(target);
    ssh::ByteStream&     stream = link.callerStream();
    ssh::detail::ensureLibssh();

    // Uvodni vymena (docs/protocols/apssh-protocol.md) a klic hostitele.
    std::vector<uint8_t> hello(ssh::detail::kPreambleMagic, ssh::detail::kPreambleMagic + ssh::detail::kPreambleMagicSize);
    hello.push_back(ssh::detail::kPreambleVersion);
    hello.push_back(0);
    REQUIRE(stream.send(hello).ok());
    ssh::detail::StreamReader reader(stream);
    std::vector<uint8_t>      head;
    REQUIRE(reader.readExactly(ssh::detail::kPreambleMagicSize + 4, 10000, head).ok());
    REQUIRE(head[ssh::detail::kPreambleMagicSize + 1] == ssh::detail::kPreambleOk);
    const size_t         key_size = (static_cast<size_t>(head[ssh::detail::kPreambleMagicSize + 2]) << 8) | head[ssh::detail::kPreambleMagicSize + 3];
    std::vector<uint8_t> key;
    REQUIRE(reader.readExactly(key_size, 10000, key).ok());
    Result<std::unique_ptr<ssh::detail::StreamBridge>> bridge = ssh::detail::StreamBridge::start(stream, reader.takePending());
    REQUIRE(bridge.ok());

    ssh_session session = ssh_new();
    REQUIRE(session != nullptr);
    int      no = 0;
    long     timeout_s = 10;
    socket_t socket = static_cast<socket_t>(bridge.value()->libsshSocket());
    (void)ssh_options_set(session, SSH_OPTIONS_PROCESS_CONFIG, &no);
    (void)ssh_options_set(session, SSH_OPTIONS_HOST, "apssh-device");
    (void)ssh_options_set(session, SSH_OPTIONS_USER, "apssh");
    (void)ssh_options_set(session, SSH_OPTIONS_HOSTKEYS, "ssh-ed25519");
    (void)ssh_options_set(session, SSH_OPTIONS_KEY_EXCHANGE, ssh::detail::kKeyExchangeAlgorithms);
    (void)ssh_options_set(session, SSH_OPTIONS_CIPHERS_C_S, ssh::detail::kCipherAlgorithms);
    (void)ssh_options_set(session, SSH_OPTIONS_CIPHERS_S_C, ssh::detail::kCipherAlgorithms);
    (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout_s);
    (void)ssh_options_set(session, SSH_OPTIONS_FD, &socket);
    REQUIRE(ssh_connect(session) == SSH_OK);
    REQUIRE(ssh_userauth_none(session, nullptr) == SSH_AUTH_SUCCESS);
    ssh_channel channel = ssh_channel_new(session);
    REQUIRE(channel != nullptr);
    REQUIRE(ssh_channel_open_session(channel) == SSH_OK);
    // pty bez shellu a odmitnute zadosti (env) necinnost neobnovi.
    CHECK(ssh_channel_request_pty(channel) == SSH_OK);
    CHECK(ssh_channel_request_env(channel, "APSSH", "1") != SSH_OK);

    // Kanal je otevreny a nic se nedeje: cil spojeni do mezi ukonci (bez opravy by cekal navzdy).
    const Clock::time_point deadline = Clock::now() + std::chrono::seconds(20);
    bool                    ended = false;
    char                    buffer[64];
    while (Clock::now() < deadline) {
        const int read = ssh_channel_read_timeout(channel, buffer, sizeof(buffer), 0, 100);
        if (read == SSH_ERROR || ssh_is_connected(session) == 0 || ssh_channel_is_closed(channel) != 0 || ssh_channel_is_eof(channel) != 0) {
            ended = true;
            break;
        }
    }
    CHECK(ended);
    ssh_channel_free(channel);
    ssh_disconnect(session);
    ssh_free(session);
    bridge.value()->finish();
    const ssh::ServerReport& report = link.finish();
    CHECK(report.authenticated);
    if (ended) {
        CHECK(report.status.code == ErrorCode::Timeout);
    }
}
