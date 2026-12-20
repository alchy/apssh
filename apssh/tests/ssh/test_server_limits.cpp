// @component apssh_ssh-tests
// @purpose   Test mezi serveru SSH: soubezna spatna hesla teze dvojice nepreskoci limit pokusu, jednotny vzdaleny banner bad_password (L-26), per-DeviceId limit 2 soubeznych neoverenych relaci (L-30), otevreny kanal bez prikazu skonci po mezi necinnosti.
// @depends   apssh_access, ap_device
//
// Posledni test mluvi s cilem primo pres libssh (kanal bez exec klient knihovny neumi otevrit) a
// pouziva vnitrni most src/ssh/bridge.h.
#include <doctest.h>

#include "ssh_test_util.h"

#include "../../src/ssh/bridge.h"

#include <ithaca/ap/device/device.h>
#include <ithaca/apssh/access/remote_access.h>

#include <libssh/libssh.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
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

TEST_CASE("ssh: L-26 jednotny vzdaleny banner bad_password — stavy uctu OS se protejsku neprozradi") {
    auto captureRawWireBanner = [](const char* reason) -> std::string {
        Target            target;
        RejectingVerifier verifier(reason, 0);
        target.custom_verifier = &verifier;
        Link             link(target);
        ssh::ByteStream& stream = link.callerStream();
        ssh::detail::ensureLibssh();

        std::vector<uint8_t> hello(ssh::detail::kPreambleMagic, ssh::detail::kPreambleMagic + ssh::detail::kPreambleMagicSize);
        hello.push_back(ssh::detail::kPreambleVersion);
        hello.push_back(0);
        REQUIRE(stream.send(hello).ok());
        ssh::detail::StreamReader reader(stream);
        std::vector<uint8_t>      head;
        REQUIRE(reader.readExactly(ssh::detail::kPreambleMagicSize + 4, 10000, head).ok());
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
        (void)ssh_userauth_none(session, nullptr);
        const int prompt_rc = ssh_userauth_kbdint(session, nullptr, nullptr);
        REQUIRE(prompt_rc == SSH_AUTH_INFO);
        REQUIRE(ssh_userauth_kbdint_setanswer(session, 0, "zkusebni-heslo-1") >= 0);
        const int auth_rc = ssh_userauth_kbdint(session, nullptr, nullptr);
        CHECK(auth_rc == SSH_AUTH_DENIED);
        char*       raw_banner = ssh_get_issue_banner(session);
        std::string banner_str = raw_banner != nullptr ? std::string(raw_banner) : std::string();
        if (raw_banner != nullptr) ssh_string_free_char(raw_banner);
        ssh_disconnect(session);
        ssh_free(session);
        bridge.value()->finish();
        link.finish();
        return banner_str;
    };

    const std::string baseline_banner = captureRawWireBanner("bad_password");
    CHECK(baseline_banner.find("account") == std::string::npos);

    for (const char* reason : {"account_locked", "password_expired", "account_restricted"}) {
        CAPTURE(reason);
        // 1. Surovy SSH banner po drate je identicky jako u bad_password.
        const std::string wire_banner = captureRawWireBanner(reason);
        CHECK(wire_banner == baseline_banner);
        CHECK(wire_banner.find(reason) == std::string::npos);

        // 2. Klient SSH vraci identicke VerificationFailed / "bad_password", ale mistni log cile duvod zaznamena.
        Target            target;
        RejectingVerifier locked(reason, 0);
        target.custom_verifier = &locked;
        Link link(target);
        ssh::ClientConfig config = callerConfig(apssh_test::kTestPassword);
        config.max_password_attempts = 1;
        auto connection = ssh::ClientConnection::open(link.callerStream(), std::move(config));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().code == ErrorCode::VerificationFailed);
        CHECK(connection.error().message == "bad_password");
        link.waitServer();
        CHECK(locked.calls() == 1);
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
    target.access.grant(target.caller_id, target.clock_ms.load());   // prihlaseni metodou none
    target.idle_timeout_ms = 400;
    // Cil ceka na dalsi zpravu SSH nejdele handshake_timeout_ms (pak kontroluje mez necinnosti).
    target.handshake_timeout_ms = 3000;
    Link                 link(target);
    ssh::ByteStream&     stream = link.callerStream();
    ssh::detail::ensureLibssh();

    // Uvodni vymena (docs/protocols/ap-protocol.md) a klic hostitele.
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

TEST_CASE("ssh: L-30 max 2 soubezna neoverena spojeni na jeden DeviceId; 3. je ihned odmitnuto, jiny DeviceId projde") {
    const std::filesystem::path dir =
        std::filesystem::temp_directory_path() /
        ("apssh_l30_unauth_limit_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    struct Cleanup {
        std::filesystem::path p;
        ~Cleanup() {
            std::error_code ec;
            std::filesystem::remove_all(p, ec);
        }
    } cleanup{dir};

    ap::device::Device::Options dev_opts;
    dev_opts.directory = (dir / "profile").generic_string();
    dev_opts.default_realm = access::kRealm;
#if defined(APSSH_ENABLE_TEST_HOOKS)
    // Test v pameti nepotrebuje sit ani OS Keychain.
#endif
    auto dev_res = ap::device::Device::open(std::move(dev_opts));
    REQUIRE_MESSAGE(dev_res.ok(), errorText(dev_res.error()));
    std::unique_ptr<ap::device::Device> device = dev_res.take();

    access::AccessService::Options svc_opts;
    svc_opts.allow_exec = true;
    svc_opts.max_connections = 16;
    svc_opts.max_unauthenticated_per_device = 2;
    svc_opts.runner = std::make_shared<apssh_test::FakeRunner>();
    svc_opts.verifier = std::make_shared<osauth::TestPasswordVerifier>(apssh_test::kTestPassword);
    svc_opts.failure_delay_ms = 0;

    auto svc_res = access::AccessService::open(*device, std::move(svc_opts));
    REQUIRE_MESSAGE(svc_res.ok(), errorText(svc_res.error()));
    std::unique_ptr<access::AccessService> service = svc_res.take();

    ap::secure::DeviceId peer_a{};
    peer_a.fill(0xAA);
    ap::secure::DeviceId peer_b{};
    peer_b.fill(0xBB);

    // 1. Dve neoverena spojeni z peer_a (zustavaji viset pred dokoncenim autentizace) projdou.
    ssh::MemoryStreamPair s1 = ssh::memoryStreamPair(1u << 16);
    ssh::MemoryStreamPair s2 = ssh::memoryStreamPair(1u << 16);
    ssh::MemoryStreamPair s3 = ssh::memoryStreamPair(1u << 16);
    REQUIRE(service->serveStream(std::move(s1.second), peer_a).ok());
    REQUIRE(service->serveStream(std::move(s2.second), peer_a).ok());

    // 2. Treti soubezne neoverene spojeni z TEHOZ peer_a je okamzite odmitnuto s Busy!
    const Status third_status = service->serveStream(std::move(s3.second), peer_a);
    CHECK_FALSE(third_status.ok());
    CHECK(third_status.code == ErrorCode::Busy);
    CHECK(s3.first->receive(1000).closed);

    // 3. Zatímco peer_a drzi sve 2 neoverene sloty, JINY DeviceId (peer_b) se bez problemu pripoji a vykona prikaz!
    ssh::MemoryStreamPair sb = ssh::memoryStreamPair(1u << 17);
    REQUIRE(service->serveStream(std::move(sb.second), peer_b).ok());
    ssh::ClientConfig cfg_b = callerConfig(apssh_test::kTestPassword);
    cfg_b.peer_device_id = device->status().device_id;
    auto client_b = ssh::ClientConnection::open(*sb.first, std::move(cfg_b));
    REQUIRE_MESSAGE(client_b.ok(), errorText(client_b.error()));
    ssh::ExecRequest req;
    req.command = "echo ok-from-b";
    auto exec_b = client_b.value()->exec(req);
    REQUIRE(exec_b.ok());
    CHECK(apssh_test::textOf(exec_b.value().output) == "ok-from-b");
    client_b.value()->close();

    // 4. Jakmile se prvni spojeni peer_a uspesne prihlasi (prejde do authenticated = true), peer_a muze otevrit dalsi!
    ssh::ClientConfig cfg_a1 = callerConfig(apssh_test::kTestPassword);
    cfg_a1.peer_device_id = device->status().device_id;
    auto client_a1 = ssh::ClientConnection::open(*s1.first, std::move(cfg_a1));
    REQUIRE_MESSAGE(client_a1.ok(), errorText(client_a1.error()));

    ssh::MemoryStreamPair s4 = ssh::memoryStreamPair(1u << 16);
    CHECK(service->serveStream(std::move(s4.second), peer_a).ok());

    client_a1.value()->close();
    s2.first->close();
    s4.first->close();
    service->shutdown();
}
