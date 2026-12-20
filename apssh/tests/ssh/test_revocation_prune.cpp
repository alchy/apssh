// @component apssh_ssh-tests
// @purpose   Test REV-HIGH-11: okamzite zruseni povoleni (grants) a ukonceni bezicich SSH relaci pri odvolani zarizeni z uctu (AccessService::pruneToAccountDevices) i pri ztrate uctu (AccountLost).
// @depends   apssh_access, ap_device
#include <doctest.h>

#include "ssh_test_util.h"

#include <ithaca/ap/device/device.h>
#include <ithaca/apssh/access/remote_access.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace ithaca;
using namespace ithaca::apssh;

namespace {

struct TempProfileDir {
    std::filesystem::path path;

    explicit TempProfileDir(const char* tag) {
        static std::atomic<uint64_t> seq{1};
        const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() /
               (std::string("apssh_revocation_") + tag + "_" + std::to_string(ticks) + "_" +
                std::to_string(seq.fetch_add(1)));
        std::error_code ec;
        std::filesystem::create_directories(path, ec);
    }

    ~TempProfileDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

template <typename Predicate>
bool waitFor(Predicate&& pred, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return pred();
}

ssh::ClientConfig makeClientConfig(const ap::secure::DeviceId& target_id, const char* password) {
    ssh::ClientConfig cfg;
    cfg.peer_device_id = target_id;
    cfg.session_id.fill(0x42);
    cfg.timeout_ms = 10000;
    if (password != nullptr) {
        const std::string pw = password;
        cfg.password = [pw](const ssh::PasswordRequest&) -> std::optional<crypto::SecretBytes> {
            return apssh_test::secretOf(pw);
        };
    }
    return cfg;
}

}  // namespace

TEST_CASE("revocation: pruneToAccountDevices okamzite zrusi grant a ukonci otevrenou SSH relaci odvolaneho zarizeni") {
    TempProfileDir dir("prune");
    apssh_test::EventLog event_log;

    ap::device::Device::Options dev_opts;
    dev_opts.directory = dir.path.generic_string();
    dev_opts.default_realm = access::kRealm;
    dev_opts.logger = &event_log.logger;
    auto dev_res = ap::device::Device::open(std::move(dev_opts));
    REQUIRE_MESSAGE(dev_res.ok(), errorText(dev_res.error()));
    std::unique_ptr<ap::device::Device> device = dev_res.take();

    auto runner = std::make_shared<apssh_test::FakeRunner>();
    auto verifier = std::make_shared<osauth::TestPasswordVerifier>(apssh_test::kTestPassword);

    access::AccessService::Options svc_opts;
    svc_opts.allow_exec = true;
    svc_opts.runner = runner;
    svc_opts.verifier = verifier;
    svc_opts.failure_delay_ms = 0;

    auto svc_res = access::AccessService::open(*device, std::move(svc_opts));
    REQUIRE_MESSAGE(svc_res.ok(), errorText(svc_res.error()));
    std::unique_ptr<access::AccessService> service = svc_res.take();

    const ap::secure::DeviceId self_id = device->status().device_id;
    ap::secure::DeviceId peer_keep{};
    peer_keep.fill(0xA1);
    ap::secure::DeviceId peer_revoked{};
    peer_revoked.fill(0xB2);

    // 1. Otevreme dve zive SSH relace: peer_keep (zustava v uctu) a peer_revoked (bude odvolan).
    ssh::MemoryStreamPair pair_keep = ssh::memoryStreamPair(1u << 18);
    ssh::MemoryStreamPair pair_revoked = ssh::memoryStreamPair(1u << 18);

    ap::control::Id16 sid_keep{};
    sid_keep.fill(0x11);
    ap::control::Id16 sid_revoked{};
    sid_revoked.fill(0x22);

    REQUIRE(service->serveStream(std::move(pair_keep.second), peer_keep, sid_keep).ok());
    REQUIRE(service->serveStream(std::move(pair_revoked.second), peer_revoked, sid_revoked).ok());

    auto client_keep_res = ssh::ClientConnection::open(*pair_keep.first, makeClientConfig(self_id, apssh_test::kTestPassword));
    REQUIRE_MESSAGE(client_keep_res.ok(), errorText(client_keep_res.error()));
    std::unique_ptr<ssh::ClientConnection> client_keep = client_keep_res.take();

    auto client_revoked_res = ssh::ClientConnection::open(*pair_revoked.first, makeClientConfig(self_id, apssh_test::kTestPassword));
    REQUIRE_MESSAGE(client_revoked_res.ok(), errorText(client_revoked_res.error()));
    std::unique_ptr<ssh::ClientConnection> client_revoked = client_revoked_res.take();

    // Oba peeri maji povoleni (grant) a dve ziva spojeni.
    CHECK(service->grants().size() == 2);
    CHECK(service->info().connections == 2);

    // 2. Na obou relacich spustime dlouhotrvajici prikaz "hang" ve vlastnich vlaknech.
    std::atomic<bool> keep_finished{false};
    std::atomic<bool> revoked_finished{false};
    Result<ssh::ExecResult> keep_outcome = makeError(ErrorCode::Internal, "not finished");
    Result<ssh::ExecResult> revoked_outcome = makeError(ErrorCode::Internal, "not finished");

    std::thread thread_keep([&] {
        ssh::ExecRequest req;
        req.command = "hang";
        keep_outcome = client_keep->exec(req);
        keep_finished.store(true);
    });
    std::thread thread_revoked([&] {
        ssh::ExecRequest req;
        req.command = "hang";
        revoked_outcome = client_revoked->exec(req);
        revoked_finished.store(true);
    });

    REQUIRE(waitFor([&] { return runner->started.load() == 2; }));

    // 3. Odebereme peer_revoked ze seznamu zarizeni uctu -> pruneToAccountDevices({self_id, peer_keep}).
    const std::vector<ap::secure::DeviceId> remaining = {self_id, peer_keep};
    const size_t pruned = service->pruneToAccountDevices(remaining);
    CHECK(pruned == 1);

    // Grant odvolaneho zarizeni zmizel okamzite, grant peer_keep zustava.
    const std::vector<access::AccessService::Grant> grants_after = service->grants();
    REQUIRE(grants_after.size() == 1);
    CHECK(grants_after[0].device_id == peer_keep);

    // Ziva SSH relace odvolaneho zarizeni i jeho bezici prikaz "hang" skoncily okamzite!
    REQUIRE(waitFor([&] { return revoked_finished.load(); }));
    thread_revoked.join();
    CHECK((!revoked_outcome.ok() || revoked_outcome.value().exit_status != 0));
    REQUIRE(waitFor([&] { return runner->terminated.load() == 1 && service->info().connections == 1; }));

    // Relace peer_keep stale zije a nebyla prerusena.
    CHECK_FALSE(keep_finished.load());

    // V logu je zaznamenana udalost access_ended s duvodem "account_revoked".
    bool found_account_revoked_log = false;
    for (const apssh_test::LoggedEvent& ev : event_log.events) {
        if (ev.message.find("\"event\":\"access_ended\"") != std::string::npos &&
            ev.message.find("\"reason\":\"account_revoked\"") != std::string::npos) {
            found_account_revoked_log = true;
            break;
        }
    }
    CHECK(found_account_revoked_log);

    // Pokus odvolaneho zarizeni pripojit se znovu bez hesla (jako by melo stary grant) selze.
    {
        ssh::MemoryStreamPair retry_pair = ssh::memoryStreamPair(1u << 16);
        REQUIRE(service->serveStream(std::move(retry_pair.second), peer_revoked).ok());
        auto retry_client = ssh::ClientConnection::open(*retry_pair.first, makeClientConfig(self_id, nullptr));
        REQUIRE_FALSE(retry_client.ok());
        CHECK(retry_client.error().message == "password_required");
    }

    // 4. Prazdne `remaining` (AccountLost) okamzite zrusi vsechny zbyvajici granty a zavre vsechna spojeni.
    CHECK(service->pruneToAccountDevices({}) == 1);
    CHECK(service->grants().empty());
    REQUIRE(waitFor([&] { return keep_finished.load(); }));
    thread_keep.join();
    REQUIRE(waitFor([&] { return runner->terminated.load() == 2 && service->info().connections == 0; }));

    // 5. Po shutdown() je callback odregistrovan a dalsi spojeni sluzba odmitne s Busy.
    service->shutdown();
    ssh::MemoryStreamPair after_shutdown = ssh::memoryStreamPair(1u << 16);
    CHECK(service->serveStream(std::move(after_shutdown.second), peer_keep).code == ErrorCode::Busy);
}

TEST_CASE("access: L-30 minimalni delka AccessPassword je 8 kodovych bodu UTF-8") {
    CHECK(access::kAccessPasswordMin == 8);
    access::AccessPassword pw;
    CHECK_FALSE(pw.isSet());
    CHECK_FALSE(pw.set(apssh_test::secretOf("123456")));     // 6 znaku: zamitnuto
    CHECK_FALSE(pw.set(apssh_test::secretOf("1234567")));    // 7 znaku: zamitnuto
    // 7 vicebajtovych UTF-8 znaku (14 bajtu, ale jen 7 kodovych bodu): zamitnuto!
    CHECK_FALSE(pw.set(apssh_test::secretOf("čřžýáíé")));
    CHECK_FALSE(pw.isSet());

    // 8 znaku projde.
    CHECK(pw.set(apssh_test::secretOf("12345678")));
    CHECK(pw.isSet());
    CHECK(pw.verify(apssh_test::secretOf("12345678")).verdict == osauth::Verdict::Accepted);
    CHECK(pw.verify(apssh_test::secretOf("12345679")).verdict == osauth::Verdict::Rejected);
    CHECK(pw.set(apssh_test::secretOf("čřžýáíéú")));
    CHECK(pw.verify(apssh_test::secretOf("čřžýáíéú")).verdict == osauth::Verdict::Accepted);
}

#if !defined(APSSH_ENABLE_TEST_HOOKS)
TEST_CASE("access: L-32 v produkcnim sestaveni AccessService i RemoteConnection odmitnou realm jiny nez apssh") {
    TempProfileDir dir("realm_lock");
    ap::device::Device::Options dev_opts;
    dev_opts.directory = dir.path.generic_string();
    dev_opts.default_realm = "apchat";
    auto dev_res = ap::device::Device::open(std::move(dev_opts));
    REQUIRE_MESSAGE(dev_res.ok(), errorText(dev_res.error()));
    std::unique_ptr<ap::device::Device> device = dev_res.take();

    access::AccessService::Options svc_opts;
    auto svc_res = access::AccessService::open(*device, std::move(svc_opts));
    CHECK_FALSE(svc_res.ok());
    CHECK(svc_res.error().code == ErrorCode::InvalidArgument);

    ap::secure::DeviceId target{};
    target.fill(0x11);
    auto conn_res = access::RemoteConnection::open(*device, target, {});
    CHECK_FALSE(conn_res.ok());
    CHECK(conn_res.error().code == ErrorCode::InvalidArgument);
}
#endif
