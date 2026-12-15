// @component apssh_ssh-tests
// @purpose   Pomucky testu SSH nad proudem: falesny spoustec prikazu, server ve vlakne nad parem proudu v pameti, hesla jako SecretBytes.
// @depends   apssh_ssh, osauth, ap-tests
#pragma once

#include "support/ap_test_util.h"

#include <ithaca/apssh/ssh/access_control.h>
#include <ithaca/apssh/ssh/byte_stream.h>
#include <ithaca/apssh/ssh/command_runner.h>
#include <ithaca/apssh/ssh/host_key.h>
#include <ithaca/apssh/ssh/ssh_client.h>
#include <ithaca/apssh/ssh/ssh_server.h>
#include <ithaca/osauth/test_password_verifier.h>

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace apssh_test {

// Pomucky testu knihovny (EventLog, LoggedEvent, patternBytes, ...).
using namespace ::ap_test;

// Heslo, ktere prijima testovaci overovac. Skutecne heslo uctu se v testech nepouziva.
inline constexpr const char* kTestPassword = "zkusebni-heslo-1";

inline ithaca::crypto::SecretBytes secretOf(std::string_view text) {
    return ithaca::crypto::SecretBytes(ithaca::crypto::ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

// Vzor dat: bajt i = (i * 31 + 7) % 251.
inline std::vector<uint8_t> patternBytes(size_t size) {
    std::vector<uint8_t> data(size);
    for (size_t index = 0; index < size; ++index) data[index] = static_cast<uint8_t>((index * 31 + 7) % 251);
    return data;
}

// Falesny spoustec: prikazy "both" (stdout "out", stderr "err", kod 7), "echo <text>", "cat"
// (vrati vstup), "big <n>" (n bajtu vzoru), "exit <n>", "hang" (bezi do ukonceni).
class FakeRunner final : public ithaca::apssh::ssh::CommandRunner {
public:
    std::atomic<int> started{0};
    std::atomic<int> terminated{0};
    std::vector<std::string> commands;   // cte se az po skonceni serveru

    ithaca::Result<std::unique_ptr<ithaca::apssh::ssh::RunningCommand>> start(const std::string& command) override {
        started.fetch_add(1);
        commands.push_back(command);
        if (command == "missing") return ithaca::makeError(ithaca::ErrorCode::NotFound, "no such command");
        return std::unique_ptr<ithaca::apssh::ssh::RunningCommand>(new Running(*this, command));
    }

private:
    class Running final : public ithaca::apssh::ssh::RunningCommand {
    public:
        Running(FakeRunner& owner, std::string command) : owner_(owner), command_(std::move(command)) {}

        bool pump(ithaca::process::IByteSink& sink, int timeout_ms) override {
            if (killed_.load()) {
                exit_ = 143;
                return false;
            }
            const auto bytes = [](std::string_view text) {
                return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size());
            };
            if (command_ == "both") {
                sink.onStdoutBytes(bytes("out"));
                sink.onStderrBytes(bytes("err"));
                exit_ = 7;
                return false;
            }
            if (command_.rfind("echo ", 0) == 0) {
                sink.onStdoutBytes(bytes(std::string_view(command_).substr(5)));
                exit_ = 0;
                return false;
            }
            if (command_.rfind("exit ", 0) == 0) {
                exit_ = std::stoi(command_.substr(5));
                return false;
            }
            if (command_.rfind("big ", 0) == 0) {
                const std::vector<uint8_t> data = patternBytes(static_cast<size_t>(std::stoul(command_.substr(4))));
                for (size_t offset = 0; offset < data.size(); offset += 4096) {
                    sink.onStdoutBytes(std::span<const uint8_t>(data).subspan(offset, data.size() - offset < 4096 ? data.size() - offset : 4096));
                }
                exit_ = 0;
                return false;
            }
            if (command_ == "cat") {
                if (!input_.empty()) {
                    sink.onStdoutBytes(input_);
                    input_.clear();
                }
                if (input_closed_) {
                    exit_ = 0;
                    return false;
                }
            }
            // "cat" bez konce vstupu a "hang": cekani jako u skutecneho procesu.
            std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms > 5 ? 5 : timeout_ms));
            return true;
        }
        ithaca::Status writeInput(std::span<const uint8_t> data) override {
            input_.insert(input_.end(), data.begin(), data.end());
            return ithaca::okStatus();
        }
        void closeInput() override { input_closed_ = true; }
        void terminate() override {
            if (!killed_.exchange(true)) owner_.terminated.fetch_add(1);
        }
        int exitStatus() const override { return exit_; }

    private:
        FakeRunner&          owner_;
        std::string          command_;
        std::vector<uint8_t> input_;
        bool                 input_closed_ = false;
        std::atomic<bool>    killed_{false};
        int                  exit_ = 0;
    };
};

// Cil: klic hostitele, povoleni, testovaci overovac, falesny spoustec a hodiny, ktere posouva test.
struct Target {
    ithaca::apssh::ssh::HostKey               host_key;
    ithaca::apssh::ssh::AccessControl         access;
    ithaca::osauth::TestPasswordVerifier      verifier{kTestPassword};
    FakeRunner                                runner;
    std::atomic<uint64_t>                     clock_ms{1'700'000'000'000ull};
    EventLog                                  log;
    ithaca::ap::secure::DeviceId           caller_id{};
    bool                                      allow_exec = true;
    ithaca::apssh::ssh::CommandRunner*        custom_runner = nullptr;
    ithaca::osauth::PasswordVerifier*         custom_verifier = nullptr;   // jinak `verifier`
    int                                       idle_timeout_ms = 0;          // 0 = vychozi
    int                                       handshake_timeout_ms = 20000; // i krok cekani na zpravu SSH

    Target() : host_key(ithaca::apssh::ssh::HostKey::generate().take()) { caller_id.fill(0xC1); }

    ithaca::apssh::ssh::ServerConfig config() {
        ithaca::apssh::ssh::ServerConfig config;
        config.host_key = &host_key;
        config.access = &access;
        config.verifier = custom_verifier != nullptr ? custom_verifier : static_cast<ithaca::osauth::PasswordVerifier*>(&verifier);
        config.allow_exec = allow_exec;
        config.runner = custom_runner != nullptr ? custom_runner : &runner;
        config.peer_device_id = caller_id;
        config.session_id.fill(0x5E);
        config.account = "ucet";
        config.logger = &log.logger;
        config.handshake_timeout_ms = handshake_timeout_ms;
        config.failure_delay_ms = 0;   // testy necekaji
        config.clock_ms = [this] { return clock_ms.load(); };
        config.sleep_ms = [](int) {};
        if (idle_timeout_ms > 0) config.idle_timeout_ms = idle_timeout_ms;
        return config;
    }
};

// Jedno spojeni: par proudu v pameti a server ve vlastnim vlakne. Destruktor pocka na server.
struct Link {
    ithaca::apssh::ssh::MemoryStreamPair pair;
    ithaca::apssh::ssh::ServerReport     report;
    std::thread                          server;

    explicit Link(Target& target, size_t capacity = 1u << 20) : pair(ithaca::apssh::ssh::memoryStreamPair(capacity)) {
        const ithaca::apssh::ssh::ServerConfig config = target.config();
        server = std::thread([this, config] { report = ithaca::apssh::ssh::serveConnection(*pair.second, config); });
    }
    ~Link() { finish(); }

    ithaca::apssh::ssh::ByteStream& callerStream() { return *pair.first; }
    // Zavre stranu volajiciho a pocka na konec serveru.
    const ithaca::apssh::ssh::ServerReport& finish() {
        if (server.joinable()) {
            pair.first->close();
            server.join();
        }
        return report;
    }
    // Pocka na konec serveru bez zavirani (server ma skoncit sam).
    const ithaca::apssh::ssh::ServerReport& waitServer() {
        if (server.joinable()) server.join();
        return report;
    }
};

// Konfigurace volajiciho: heslo `password` (nullptr = heslo neni); pocita, kolikrat se cil zeptal.
inline ithaca::apssh::ssh::ClientConfig callerConfig(const char* password, std::atomic<int>* asked = nullptr, EventLog* log = nullptr) {
    ithaca::apssh::ssh::ClientConfig config;
    config.peer_device_id.fill(0x7A);
    config.session_id.fill(0x5E);
    config.timeout_ms = 20000;
    if (log != nullptr) config.logger = &log->logger;
    if (password != nullptr) {
        const std::string text = password;
        config.password = [text, asked](const ithaca::apssh::ssh::PasswordRequest&) -> std::optional<ithaca::crypto::SecretBytes> {
            if (asked != nullptr) asked->fetch_add(1);
            return secretOf(text);
        };
    }
    return config;
}

inline std::string textOf(const std::vector<uint8_t>& bytes) { return std::string(bytes.begin(), bytes.end()); }

// Jmena udalosti ze zaznamu logu v poradi ("ssh_started", ...).
inline std::vector<std::string> eventNames(const EventLog& log) {
    std::vector<std::string> names;
    for (const LoggedEvent& event : log.events) {
        const size_t begin = event.message.find("\"event\":\"");
        if (begin == std::string::npos) continue;
        const size_t end = event.message.find('"', begin + 9);
        names.push_back(event.message.substr(begin + 9, end - begin - 9));
    }
    return names;
}

}  // namespace apssh_test
