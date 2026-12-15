// @component apssh_ssh-tests
// @purpose   Prekladany priklad ze stranky docs/api/apssh_ssh.md: server a klient SSH nad parem proudu v pameti, heslo overuje testovaci overovac, prikaz vykona shell uctu.
// @depends   apssh_ssh, osauth
#include <doctest.h>

#include <ithaca/apssh/ssh/access_control.h>
#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/apssh/ssh/command_runner.h>
#include <ithaca/apssh/ssh/host_key.h>
#include <ithaca/apssh/ssh/ssh_client.h>
#include <ithaca/apssh/ssh/ssh_server.h>
#include <ithaca/osauth/test_password_verifier.h>

#include <optional>
#include <string>
#include <thread>

using namespace ithaca;
using namespace ithaca::apssh;

TEST_CASE("apssh_ssh: priklad ze stranky") {
    // Cil: klic hostitele, povoleni a pokusy, overovac hesla, spoustec prikazu.
    Result<ssh::HostKey> host_key = ssh::HostKey::generate();
    REQUIRE(host_key.ok());
    ssh::AccessControl                  access;
    osauth::TestPasswordVerifier        verifier("heslo-jen-pro-test");   // v programu: osauth::systemPasswordVerifier()
    std::unique_ptr<ssh::CommandRunner> runner = ssh::shellCommandRunner();

    ssh::ServerConfig server;
    server.host_key = &host_key.value();
    server.access = &access;
    server.verifier = &verifier;
    server.allow_exec = true;             // vychozi je zakazano
    server.runner = runner.get();
    server.account = "ucet";
    server.failure_delay_ms = 0;

    // Proud: v programu relace mezi zarizenimi, tady par v pameti.
    ssh::MemoryStreamPair pair = ssh::memoryStreamPair();
    ssh::ServerReport     report;
    std::thread           target([&] { report = ssh::serveConnection(*pair.second, server); });

    // Volajici: heslo si knihovna vyzada, jen kdyz ho cil chce.
    ssh::ClientConfig client;
    client.password = [](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
        const std::string typed = "heslo-jen-pro-test";
        return crypto::SecretBytes(crypto::ByteView(reinterpret_cast<const uint8_t*>(typed.data()), typed.size()));
    };
    auto connection = ssh::ClientConnection::open(*pair.first, client);
    REQUIRE_MESSAGE(connection.ok(), errorText(connection.error()));

    ssh::ExecRequest request;
    request.command = "echo ahoj; exit 4";
    request.timeout_ms = 60000;
    Result<ssh::ExecResult> result = connection.value()->exec(request);
    REQUIRE_MESSAGE(result.ok(), errorText(result.error()));
    CHECK(std::string(result.value().output.begin(), result.value().output.end()).find("ahoj") != std::string::npos);
    CHECK(result.value().exit_status == 4);

    connection.value()->close();
    target.join();
    CHECK(report.authenticated);
    CHECK(access.hasGrant(server.peer_device_id));   // dalsi spojeni tehoz zarizeni uz heslo nechce
}
