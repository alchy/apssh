// @component apssh_ssh-tests
// @purpose   Test SSH nad proudem v pameti: klic hostitele bez TOFU, heslo jen poprve a pak povoleni, spatna hesla a blokace, exec se stdout / stderr / kodem, zruseni povoleni, log.
// @depends   -
//
// Klient a server bezi v jednom procesu nad parem proudu v pameti; heslo overuje pojmenovany
// testovaci overovac (osauth::TestPasswordVerifier) - skutecne heslo uctu se nepouziva nikdy.
// Testy nezavisi na planovani vlaken: kazdy krok ceka na odpoved protejsku.
#include <doctest.h>

#include "ssh_test_util.h"

#include <algorithm>
#include <string>

using namespace ithaca;
using namespace ithaca::apssh;
using apssh_test::callerConfig;
using apssh_test::eventNames;
using apssh_test::kTestPassword;
using apssh_test::Link;
using apssh_test::Target;
using apssh_test::textOf;

namespace {

int countOf(const std::vector<std::string>& names, const std::string& name) {
    return static_cast<int>(std::count(names.begin(), names.end(), name));
}

}  // namespace

TEST_CASE("ssh: heslo jen poprve, pak povoleni; exec vraci stdout, stderr a navratovy kod") {
    Target target;
    std::atomic<int> asked{0};
    {
        Link link(target);
        apssh_test::EventLog caller_log;
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked, &caller_log));
        REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
        CHECK(connection.value()->usedPassword());
        CHECK(connection.value()->hostKeyFingerprint() == target.host_key.fingerprint());
        CHECK(asked.load() == 1);

        ssh::ExecRequest request;
        request.command = "both";
        Result<ssh::ExecResult> result = connection.value()->exec(request);
        REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
        CHECK(textOf(result.value().output) == "out");
        CHECK(textOf(result.value().error_output) == "err");
        CHECK(result.value().exit_status == 7);

        // Druhy prikaz v temze spojeni.
        request.command = "echo ahoj svete";
        result = connection.value()->exec(request);
        REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
        CHECK(textOf(result.value().output) == "ahoj svete");
        CHECK(result.value().exit_status == 0);
        connection.value()->close();

        const ssh::ServerReport& report = link.waitServer();
        CHECK_MESSAGE(report.status.ok(), errorText(report.status));
        CHECK(report.authenticated);
        CHECK(report.by_password);
        CHECK(report.commands == 2);

        const std::vector<std::string> caller_events = eventNames(caller_log);
        CHECK(caller_events == std::vector<std::string>{"ssh_started", "ssh_authenticated", "channel_opened", "exec_started", "exec_finished",
                                                        "channel_closed", "channel_opened", "exec_started", "exec_finished", "channel_closed"});
    }
    CHECK(target.verifier.calls() == 1);
    CHECK(target.access.hasGrant(target.caller_id));
    CHECK(target.runner.commands == std::vector<std::string>{"both", "echo ahoj svete"});

    const std::vector<std::string> events = eventNames(target.log);
    CHECK(events == std::vector<std::string>{"ssh_started", "ssh_authentication_requested", "ssh_authenticated", "access_granted",
                                             "channel_opened", "exec_started", "exec_finished", "channel_closed",
                                             "channel_opened", "exec_started", "exec_finished", "channel_closed"});
    // Heslo ani prikaz v logu nejsou.
    for (const apssh_test::LoggedEvent& event : target.log.events) {
        CHECK(event.channel == "apssh.session");
        CHECK(event.message.find(kTestPassword) == std::string::npos);
        CHECK(event.message.find("ahoj") == std::string::npos);
    }

    // Druhe spojeni tehoz zarizeni: bez hesla (povoleni).
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
        CHECK_FALSE(connection.value()->usedPassword());
        ssh::ExecRequest request;
        request.command = "exit 3";
        Result<ssh::ExecResult> result = connection.value()->exec(request);
        REQUIRE(result.ok());
        CHECK(result.value().exit_status == 3);
        connection.value()->close();
        const ssh::ServerReport& report = link.waitServer();
        CHECK(report.authenticated);
        CHECK_FALSE(report.by_password);
    }
    CHECK(target.verifier.calls() == 1);   // heslo se podruhe neoverovalo
    CHECK(asked.load() == 1);
}

TEST_CASE("ssh: bez povoleni a bez hesla se dovnitr nejde") {
    Target target;
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
    REQUIRE_FALSE(connection.ok());
    CHECK(connection.error().code == ErrorCode::VerificationFailed);
    CHECK(connection.error().message == "password_required");
    const ssh::ServerReport& report = link.waitServer();
    CHECK_FALSE(report.authenticated);
    CHECK(target.verifier.calls() == 0);
    CHECK(target.runner.started.load() == 0);
    CHECK_FALSE(target.access.hasGrant(target.caller_id));
}

TEST_CASE("ssh: zruseni zadani hesla se loguje jako cancelled a neni to pokus") {
    Target target;
    Link link(target);
    apssh_test::EventLog caller_log;
    ssh::ClientConfig config = callerConfig(nullptr, nullptr, &caller_log);
    config.password = [](const ssh::PasswordRequest& request) -> std::optional<crypto::SecretBytes> {
        CHECK(request.prompt == "Password for ucet: ");
        CHECK(request.attempt == 1);
        return std::nullopt;
    };
    auto connection = ssh::ClientConnection::open(link.callerStream(), std::move(config));
    REQUIRE_FALSE(connection.ok());
    CHECK(connection.error().message == "password_required");
    link.waitServer();
    CHECK(countOf(eventNames(caller_log), "ssh_authentication_failed") == 1);
    CHECK(target.access.attemptsLeft(target.caller_id, "ucet", target.clock_ms.load()) == 3);
}

TEST_CASE("ssh: tri spatna hesla blokuji zarizeni na 15 minut; po blokaci spravne heslo projde") {
    Target target;
    std::atomic<int> asked{0};
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig("spatne-heslo", &asked));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().code == ErrorCode::Busy);
        CHECK(connection.error().message == "blocked:900");
        link.waitServer();
    }
    CHECK(asked.load() == 3);
    CHECK(target.verifier.calls() == 3);
    CHECK_FALSE(target.access.hasGrant(target.caller_id));
    {
        const std::vector<std::string> events = eventNames(target.log);
        CHECK(countOf(events, "ssh_authentication_failed") == 3);
        CHECK(countOf(events, "access_blocked") == 1);
        CHECK(countOf(events, "ssh_authenticated") == 0);
        bool saw_last = false;
        for (const apssh_test::LoggedEvent& event : target.log.events) {
            CHECK(event.message.find("spatne-heslo") == std::string::npos);
            if (event.message.find("\"attempts_left\":0") != std::string::npos && event.message.find("bad_password") != std::string::npos) saw_last = true;
        }
        CHECK(saw_last);
    }

    // Behem blokace cil heslo vubec neoveruje - ani spravne.
    target.clock_ms.fetch_add(60 * 1000);
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().code == ErrorCode::Busy);
        CHECK(connection.error().message == "blocked:840");
        link.waitServer();
    }
    CHECK(target.verifier.calls() == 3);
    CHECK(asked.load() == 3);   // volajici se na heslo ani neptal

    // Po 15 minutach spravne heslo projde.
    target.clock_ms.fetch_add(15 * 60 * 1000);
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
        connection.value()->close();
        link.waitServer();
    }
    CHECK(target.verifier.calls() == 4);
    CHECK(target.access.hasGrant(target.caller_id));
}

TEST_CASE("ssh: jedno spatne heslo a pak spravne - pocitadlo se nuluje") {
    Target target;
    Link link(target);
    int attempt = 0;
    ssh::ClientConfig config = callerConfig(nullptr);
    config.password = [&attempt](const ssh::PasswordRequest& request) -> std::optional<crypto::SecretBytes> {
        ++attempt;
        CHECK(request.attempt == attempt);
        return apssh_test::secretOf(attempt == 1 ? "preklep" : kTestPassword);
    };
    auto connection = ssh::ClientConnection::open(link.callerStream(), std::move(config));
    REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
    connection.value()->close();
    link.waitServer();
    CHECK(attempt == 2);
    CHECK(target.access.attemptsLeft(target.caller_id, "ucet", target.clock_ms.load()) == 3);
    CHECK(target.access.hasGrant(target.caller_id));
}

TEST_CASE("ssh: kdyz heslo nejde overit, neni to pokus a volajici se dozvi duvod") {
    Target target;
    target.verifier.setUnavailable(true);
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword));
    REQUIRE_FALSE(connection.ok());
    CHECK(connection.error().code == ErrorCode::Unsupported);
    CHECK(connection.error().message == "verifier_unavailable");
    link.waitServer();
    CHECK(target.access.attemptsLeft(target.caller_id, "ucet", target.clock_ms.load()) == 3);
    CHECK_FALSE(target.access.hasGrant(target.caller_id));
    bool logged = false;
    for (const apssh_test::LoggedEvent& event : target.log.events) {
        if (event.message.find("policy_denied") != std::string::npos) logged = true;
    }
    CHECK(logged);
}

TEST_CASE("ssh: cil bez povolenych prikazu odmitne uz uvodni vymenu") {
    Target target;
    target.allow_exec = false;
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword));
    REQUIRE_FALSE(connection.ok());
    CHECK(connection.error().code == ErrorCode::Unsupported);
    CHECK(connection.error().message == "policy_denied");
    const ssh::ServerReport& report = link.waitServer();
    CHECK(report.status.code == ErrorCode::Unsupported);
    CHECK(target.verifier.calls() == 0);
    CHECK(countOf(eventNames(target.log), "ssh_started") == 0);
}

// Proud, ktery v odpovedi cile podvrhne jiny klic hostitele (utocnik uprostred by musel prolomit
// apssh obal; test overuje, ze i pak SSH trva na klici z uvodni vymeny).
namespace {

class KeySwappingStream final : public ssh::ByteStream {
public:
    KeySwappingStream(ssh::ByteStream& inner, std::string other_line) : inner_(inner), other_line_(std::move(other_line)) {}
    Status send(std::span<const uint8_t> data) override { return inner_.send(data); }
    Received receive(int timeout_ms) override {
        Received received = inner_.receive(timeout_ms);
        if (!swapped_ && !received.data.empty()) {
            // Odpoved uvodni vymeny: znacka (8) + verze + stav + delka (2) + radek klice stejne delky.
            buffer_.insert(buffer_.end(), received.data.begin(), received.data.end());
            if (buffer_.size() < 12 + other_line_.size()) {
                received.data.clear();
                return received;
            }
            std::copy(other_line_.begin(), other_line_.end(), buffer_.begin() + 12);
            received.data = std::move(buffer_);
            swapped_ = true;
        }
        return received;
    }
    void close() override { inner_.close(); }

private:
    ssh::ByteStream&     inner_;
    std::string          other_line_;
    std::vector<uint8_t> buffer_;
    bool                 swapped_ = false;
};

}  // namespace

TEST_CASE("ssh: jiny klic hostitele nez z uvodni vymeny = spojeni se odmitne pred heslem") {
    Target target;
    Result<ssh::HostKey> other = ssh::HostKey::generate();
    REQUIRE(other.ok());
    REQUIRE(other.value().publicLine().size() == target.host_key.publicLine().size());
    std::atomic<int> asked{0};
    Link link(target);
    KeySwappingStream stream(link.callerStream(), other.value().publicLine());
    auto connection = ssh::ClientConnection::open(stream, callerConfig(kTestPassword, &asked));
    REQUIRE_FALSE(connection.ok());
    CHECK(connection.error().code == ErrorCode::VerificationFailed);
    CHECK(connection.error().message == "host_key_mismatch");
    link.waitServer();
    CHECK(asked.load() == 0);
    CHECK(target.verifier.calls() == 0);
}

TEST_CASE("ssh: protejsek, ktery nemluvi uvodni vymenou, je chyba formatu na obou stranach") {
    Target target;
    {
        Link link(target);
        const std::vector<uint8_t> junk = apssh_test::bytesOf("SSH-2.0-neco\r\n");
        REQUIRE(link.callerStream().send(junk).ok());
        const ssh::ServerReport& report = link.waitServer();
        CHECK(report.status.code == ErrorCode::Format);
    }
    {
        ssh::MemoryStreamPair pair = ssh::memoryStreamPair();
        REQUIRE(pair.second->send(apssh_test::bytesOf("HTTP/1.1 400 x\r\n\r\n")).ok());
        auto connection = ssh::ClientConnection::open(*pair.first, callerConfig(kTestPassword));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().code == ErrorCode::Format);
    }
    {
        // Jina verze uvodni vymeny.
        Link link(target);
        std::vector<uint8_t> hello = apssh_test::bytesOf("apsshssh");
        hello.push_back(9);
        hello.push_back(0);
        REQUIRE(link.callerStream().send(hello).ok());
        const ssh::ServerReport& report = link.waitServer();
        CHECK(report.status.code == ErrorCode::Unsupported);
        ssh::ByteStream::Received reply = link.callerStream().receive(5000);
        REQUIRE(reply.data.size() == 12);
        CHECK(reply.data[9] == 1);
    }
}

TEST_CASE("ssh: vstup prikazu, velky vystup a vystup po castech") {
    Target target;
    target.access.grant(target.caller_id, target.clock_ms.load());
    Link link(target, 64 * 1024);   // maly proud: overuje zpetny tlak mostu
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
    REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));

    ssh::ExecRequest request;
    request.command = "cat";
    request.input = apssh_test::patternBytes(300'000);
    Result<ssh::ExecResult> result = connection.value()->exec(request);
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CHECK(result.value().output == request.input);
    CHECK(result.value().exit_status == 0);
    CHECK_FALSE(result.value().output_truncated);

    // Mez sbiraneho vystupu: zbytek se zahodi, prikaz dobehne a kod plati.
    ssh::ExecRequest limited;
    limited.command = "big 3000000";
    limited.max_output_bytes = 100'000;
    Result<ssh::ExecResult> cut = connection.value()->exec(limited);
    REQUIRE_MESSAGE(cut.ok(), errorText(cut.error()));
    CHECK(cut.value().output.size() + cut.value().error_output.size() == 100'000);
    CHECK(cut.value().output_truncated);
    CHECK(cut.value().exit_status == 0);

    ssh::ExecRequest big;
    big.command = "big 3000000";
    std::vector<uint8_t> collected;
    int stderr_parts = 0;
    big.on_output = [&](std::span<const uint8_t> data, bool is_stderr) {
        if (is_stderr) ++stderr_parts;
        collected.insert(collected.end(), data.begin(), data.end());
    };
    result = connection.value()->exec(big);
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CHECK(result.value().output.empty());
    CHECK(collected == apssh_test::patternBytes(3'000'000));
    CHECK(stderr_parts == 0);
    CHECK(result.value().exit_status == 0);

    // Prikaz, ktery nejde spustit: kod 126 a hlaska na stderr.
    ssh::ExecRequest missing;
    missing.command = "missing";
    result = connection.value()->exec(missing);
    REQUIRE(result.ok());
    CHECK(result.value().exit_status == 126);
    CHECK(textOf(result.value().error_output).find("could not be started") != std::string::npos);
    connection.value()->close();
    link.waitServer();
}

TEST_CASE("ssh: mez prikazu zavre spojeni a cil prikaz ukonci") {
    Target target;
    target.access.grant(target.caller_id, target.clock_ms.load());
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
    REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
    ssh::ExecRequest request;
    request.command = "hang";
    request.timeout_ms = 300;
    Result<ssh::ExecResult> result = connection.value()->exec(request);
    REQUIRE_FALSE(result.ok());
    CHECK(result.error().code == ErrorCode::Timeout);
    link.waitServer();   // server skonci sam: volajici odesel
    CHECK(target.runner.terminated.load() == 1);
    // Spojeni je zavrene: dalsi prikaz je chyba.
    CHECK(connection.value()->exec(request).error().code == ErrorCode::Io);
}

TEST_CASE("ssh: volajici zrusi sve povoleni (access-end@apssh); dalsi spojeni chce znovu heslo") {
    Target target;
    std::atomic<int> asked{0};
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
        CHECK(target.access.hasGrant(target.caller_id));
        const Status ended = connection.value()->endAccess();
        CHECK_MESSAGE(ended.ok(), errorText(ended));
        connection.value()->close();
        const ssh::ServerReport& report = link.waitServer();
        CHECK(report.access_ended);
    }
    CHECK_FALSE(target.access.hasGrant(target.caller_id));
    CHECK(countOf(eventNames(target.log), "access_ended") == 1);
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
        CHECK(connection.value()->usedPassword());
        connection.value()->close();
        link.waitServer();
    }
    CHECK(asked.load() == 2);
}

TEST_CASE("ssh: cil odvola povoleni - dalsi spojeni chce heslo") {
    Target target;
    target.access.grant(target.caller_id, target.clock_ms.load());
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE(connection.ok());
        connection.value()->close();
        link.waitServer();
    }
    CHECK(target.access.revoke(target.caller_id));
    {
        Link link(target);
        auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE_FALSE(connection.ok());
        CHECK(connection.error().message == "password_required");
        link.waitServer();
    }
}

TEST_CASE("ssh: skutecny shell uctu - stdout, stderr a navratovy kod") {
    // Jediny test se skutecnym podprocesem: prikaz je platny v PowerShellu i v sh.
    Target target;
    std::unique_ptr<ssh::CommandRunner> runner = ssh::shellCommandRunner();
    target.custom_runner = runner.get();
    target.access.grant(target.caller_id, target.clock_ms.load());
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
    REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));
    ssh::ExecRequest request;
    request.command = "echo apssh-exec-ok; exit 5";
    request.timeout_ms = 60000;
    Result<ssh::ExecResult> result = connection.value()->exec(request);
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CHECK(textOf(result.value().output).find("apssh-exec-ok") != std::string::npos);
    CHECK(result.value().exit_status == 5);

    // Chyba prikazu a chyba syntaxe: na stderr je hlaska shellu, ale nikdy vnitrni obal prikazu
    // (Windows: PowerShell by jinak vypsal cely text predany v -Command).
    for (const char* broken : {"apssh-neexistuje-xyz", "echo \"nedokonceny"}) {
        ssh::ExecRequest failing;
        failing.command = broken;
        failing.timeout_ms = 60000;
        Result<ssh::ExecResult> failed = connection.value()->exec(failing);
        REQUIRE_MESSAGE(failed.ok(), errorText(failed.error()));
        CAPTURE(broken);
        CHECK(failed.value().exit_status > 0);
        const std::string errors = textOf(failed.value().error_output);
        CAPTURE(errors);
        CHECK_FALSE(errors.empty());
        for (const char* wrapper : {"OutputEncoding", "apsshCommand", "FromBase64String", "LASTEXITCODE", "scriptblock"}) {
            CHECK(errors.find(wrapper) == std::string::npos);
        }
    }
    connection.value()->close();
    link.waitServer();

    const std::vector<std::string> line = ssh::shellCommandLine("echo x");
    REQUIRE(line.size() >= 3);
#if defined(_WIN32)
    CHECK(line.back().find("echo x") == std::string::npos);   // prikaz je v obalu jako base64
    CHECK(line.back().find("ZWNobyB4") != std::string::npos);
#else
    CHECK(line.back() == "echo x");
#endif
}

TEST_CASE("ssh: M-22 vyprseni grantu po 30m necinnosti i po 8h maximalniho TTL vyzaduje znovu heslo") {
    constexpr uint64_t kMinute = 60ull * 1000ull;
    constexpr uint64_t kHour = 3600ull * 1000ull;

    Target target;
    std::atomic<int> asked{0};

    // 1. Prvni spojeni s heslem vytvori grant.
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE(conn.ok());
        CHECK(conn.value()->usedPassword());
        conn.value()->close();
        link.waitServer();
    }
    CHECK(asked.load() == 1);

    // 2. Po 20 minutach (< 30m idle) spojeni bez hesla projde a obnovi last_used_at.
    target.clock_ms.fetch_add(20 * kMinute);
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE(conn.ok());
        CHECK_FALSE(conn.value()->usedPassword());
        conn.value()->close();
        link.waitServer();
    }

    // 3. Dalsich 20 minut (40m od vzniku, ale jen 20m od posledniho pouziti): stale platne!
    target.clock_ms.fetch_add(20 * kMinute);
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE(conn.ok());
        conn.value()->close();
        link.waitServer();
    }

    // 4. Po 30 minutach necinnosti grant vyprsi -> spojeni bez hesla selze s password_required.
    target.clock_ms.fetch_add(30 * kMinute);
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE_FALSE(conn.ok());
        CHECK(conn.error().message == "password_required");
        link.waitServer();
    }

    // 5. Znovu zadame heslo a udrzujeme aktivitu kazdych 20 minut az za hranici 8 hodin (max TTL).
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(kTestPassword, &asked));
        REQUIRE(conn.ok());
        conn.value()->close();
        link.waitServer();
    }
    CHECK(asked.load() == 2);

    for (int step = 0; step < 23; ++step) {   // 23 * 20 min = 7h 40m (< 8h)
        target.clock_ms.fetch_add(20 * kMinute);
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE(conn.ok());
        conn.value()->close();
        link.waitServer();
    }

    // Dalsich 20 minut = presne 8 hodin od granted_at -> i pres aktivitu pred 20m vyprsi max TTL!
    target.clock_ms.fetch_add(20 * kMinute);
    static_assert(24 * 20 * kMinute == 8 * kHour);
    {
        Link link(target);
        auto conn = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
        REQUIRE_FALSE(conn.ok());
        CHECK(conn.error().message == "password_required");
        link.waitServer();
    }
}
