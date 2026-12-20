// @component apssh_ssh-tests
// @purpose   Test interaktivniho shellu pres SSH v pameti: vstup a vystup, navratovy kod, zmena velikosti, odpojeni uzivatelem, odmitnuti.
// @depends   -
//
// Shell je skutecny (shellCommandRunner nad PtyProcess): prikazy jsou platne v PowerShellu i v sh.
#include <doctest.h>

#include "ssh_test_util.h"

#include <chrono>
#include <string>

using namespace ithaca;
using namespace ithaca::apssh;
using apssh_test::callerConfig;
using apssh_test::Link;
using apssh_test::Target;

namespace {

#if defined(_WIN32)
const std::string kEnter = "\r";
#else
const std::string kEnter = "\n";
#endif

// Uzivatel u terminalu: po dosazeni textu na obrazovce posle dalsi radek; po mezi to vzda.
struct User {
    std::vector<std::pair<std::string, std::string>> steps;   // (na co cekat, co napsat)
    std::string                                      screen;
    size_t                                           step = 0;
    size_t                                           seen = 0;    // odkud hledat dalsi ocekavany text
    std::chrono::milliseconds                        pause{0};    // prodleva mezi ocekavanym textem a psanim
    std::chrono::steady_clock::time_point            found_at{};
    std::string                                      leave_on;    // text, po kterem se uzivatel odpoji
    std::chrono::steady_clock::time_point            deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    bool                                             gave_up = false;

    ssh::ShellRequest request() {
        ssh::ShellRequest out;
        out.size = {100, 30};
        out.on_output = [this](std::span<const uint8_t> data) { screen.append(reinterpret_cast<const char*>(data.data()), data.size()); };
        out.read_input = [this](std::vector<uint8_t>& input) {
            if (std::chrono::steady_clock::now() > deadline) {
                gave_up = true;
                return false;
            }
            if (!leave_on.empty() && screen.find(leave_on) != std::string::npos) return false;
            if (step < steps.size()) {
                const size_t found = steps[step].first.empty() ? seen : screen.find(steps[step].first, seen);
                const auto now = std::chrono::steady_clock::now();
                if (found != std::string::npos && found_at == std::chrono::steady_clock::time_point{}) found_at = now;
                if (found != std::string::npos && now - found_at >= pause) {
                    found_at = {};
                    seen = found + steps[step].first.size();
                    input.insert(input.end(), steps[step].second.begin(), steps[step].second.end());
                    ++step;
                }
            }
            return true;
        };
        return out;
    }
};

struct Shell {
    Target                                        target;
    std::unique_ptr<ssh::CommandRunner>           runner = ssh::shellCommandRunner();
    std::unique_ptr<Link>                         link;
    std::unique_ptr<ssh::ClientConnection>        connection;

    Shell() {
        target.custom_runner = runner.get();
        target.access.grant(target.caller_id, target.clock_ms.load());
        link = std::make_unique<Link>(target);
        auto opened = ssh::ClientConnection::open(link->callerStream(), callerConfig(nullptr));
        REQUIRE_MESSAGE(opened.ok(), errorText(opened.error()));
        connection = opened.take();
    }
};

}  // namespace

TEST_CASE("ssh: shell - prikaz, vystup a navratovy kod") {
    Shell shell;
    User  user;
    // Vysledek 41+1 se v napsanem radku nevyskytuje, takze nejde o ozvenu vstupu.
    user.steps = {{"", "echo apssh-$(41+1)" + kEnter}};
#if !defined(_WIN32)
    user.steps[0].second = "echo apssh-$((41+1))" + kEnter;
#endif
    user.steps.push_back({"apssh-42", "exit 6" + kEnter});
    Result<ssh::ShellResult> result = shell.connection->shell(user.request());
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CAPTURE(user.screen);
    CHECK_FALSE(user.gave_up);
    CHECK_FALSE(result.value().disconnected);
    CHECK(result.value().exit_status == 6);
    shell.connection->close();
    CHECK(shell.link->waitServer().commands == 1);
}

TEST_CASE("ssh: shell - zmena velikosti a odpojeni uzivatelem ukonci shell na cili") {
    Shell shell;
    User  user;
#if defined(_WIN32)
    const std::string ask = "'size=' + [Console]::WindowWidth + 'x' + [Console]::WindowHeight" + kEnter;
    const std::string first = "size=100x30";
    const std::string second = "size=132x43";
#else
    const std::string ask = "stty size" + kEnter;
    const std::string first = "30 100";
    const std::string second = "43 132";
#endif
    user.steps = {{"", ask}, {first, ask}};
    user.leave_on = second;
    user.pause = std::chrono::milliseconds(500);   // nova velikost se k shellu dostava zvlast od vstupu
    ssh::ShellRequest request = user.request();
    request.current_size = [&user, &first] {
        return user.screen.find(first) == std::string::npos ? process::PtySize{100, 30} : process::PtySize{132, 43};
    };
    Result<ssh::ShellResult> result = shell.connection->shell(request);
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CAPTURE(user.screen);
    CHECK_FALSE(user.gave_up);
    CHECK(result.value().disconnected);
    shell.connection->close();
    CHECK(shell.link->waitServer().commands == 1);
}

TEST_CASE("ssh: shell - spoustec bez terminalu zadost odmitne") {
    Target target;
    target.access.grant(target.caller_id, target.clock_ms.load());
    Link link(target);
    auto connection = ssh::ClientConnection::open(link.callerStream(), callerConfig(nullptr));
    REQUIRE(connection.ok());
    Result<ssh::ShellResult> result = connection.value()->shell({});
    REQUIRE_FALSE(result.ok());
    CHECK(result.error().code == ErrorCode::Unsupported);
    connection.value()->close();
    link.waitServer();
}
