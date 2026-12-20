// @component apssh_ssh-tests
// @purpose   Test bezpecnostniho ztvrzeni programu apssh (C-07 PlatformDeviceKeys s uklidem OS Keychainu, M-23 0700/0600 a symlinky, L-32/L-33/M-01 produkcni brany, M-26 ciste ukonceni na SIGTERM/SIGINT).
// @depends   core, crypto, io, process
#include <doctest.h>

#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/io/private_file.h>
#include <ithaca/process/process.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#  include <signal.h>
#endif

using namespace ithaca;

#if defined(APSSH_PROGRAM_PATH)

namespace {

struct CliResult {
    int         code = -1;
    std::string out;
    std::string err;
};

struct StringSink final : process::IByteSink {
    std::string out;
    std::string err;
    void onStdoutBytes(std::span<const uint8_t> data) override {
        out.append(reinterpret_cast<const char*>(data.data()), data.size());
    }
    void onStderrBytes(std::span<const uint8_t> data) override {
        err.append(reinterpret_cast<const char*>(data.data()), data.size());
    }
};

CliResult runApssh(std::vector<std::string> args,
                   std::vector<std::pair<std::string, std::string>> env = {},
                   bool use_software_keys_in_hook_build = true) {
    process::ProcessSpec spec;
    spec.search_path = false;
    spec.args.push_back(APSSH_PROGRAM_PATH);
    for (std::string& a : args) spec.args.push_back(std::move(a));
#if defined(APSSH_ENABLE_TEST_HOOKS)
    if (use_software_keys_in_hook_build) {
        spec.env.emplace_back("APSSH_TEST_SOFTWARE_KEYS", "1");
    } else {
        spec.env.emplace_back("APSSH_TEST_SOFTWARE_KEYS", "0");
    }
#else
    (void)use_software_keys_in_hook_build;
#endif
    for (auto& kv : env) spec.env.push_back(std::move(kv));
    spec.timeout_s = 30;

    process::Process proc;
    if (!proc.start(spec).ok()) return {};
    StringSink sink;
    while (proc.pumpBytes(&sink, 50)) {
    }
    CliResult res;
    res.code = proc.exitInfo().code;
    res.out = std::move(sink.out);
    res.err = std::move(sink.err);
    return res;
}

struct TempCliProfile {
    std::filesystem::path base;
    std::filesystem::path profile;
    bool                  clean_platform_keys = false;

    explicit TempCliProfile(const char* tag, bool with_platform_keys = false)
        : clean_platform_keys(with_platform_keys) {
        static std::atomic<uint64_t> seq{1};
        const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
        base = std::filesystem::temp_directory_path() /
               (std::string("apssh_cli_sec_") + tag + "_" + std::to_string(ticks) + "_" +
                std::to_string(seq.fetch_add(1)));
        profile = base / "prof";
        std::error_code ec;
        std::filesystem::create_directories(base, ec);
    }

    int deletePlatformKeys() noexcept {
        if (!clean_platform_keys) return 0;
        // Spustime `apssh delete-keys --yes`, aby polozku v macOS Keychainu smazal tentyz binarni
        // program `apssh`, ktery ji vytvoril (vlastnik SecAccess ACL zaznamu).
        const CliResult res =
            runApssh({"--profile", profile.generic_string(), "delete-keys", "--yes"}, {}, /*use_software_keys_in_hook_build=*/false);
        return res.code;
    }

    ~TempCliProfile() {
        (void)deletePlatformKeys();
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
    }
};

}  // namespace

TEST_CASE("cli_security: C-07 apssh status pouziva nativni PlatformDeviceKeys (nikdy software) a uklizi klice") {
    TempCliProfile tmp("c07_hw_keys", /*with_platform_keys=*/true);

    const CliResult res = runApssh({"--profile", tmp.profile.generic_string(), "--lang", "en", "status"},
                                   {}, /*use_software_keys_in_hook_build=*/false);
    CAPTURE(res.out);
    CAPTURE(res.err);
    REQUIRE(res.code == 0);

    // keys: radek musi hlasit skutecne OS / HW uloziste, nikdy "software".
    const bool valid_hw_backend =
        res.out.find("keys:          macos_secure_enclave\n") != std::string::npos ||
        res.out.find("keys:          macos_keychain\n") != std::string::npos ||
        res.out.find("keys:          windows_tpm\n") != std::string::npos ||
        res.out.find("keys:          windows_cng\n") != std::string::npos ||
        res.out.find("keys:          linux_keyring\n") != std::string::npos;
    CHECK(valid_hw_backend);
    CHECK(res.out.find("keys:          software") == std::string::npos);

    // Explicitne smazeme klice z OS uloziste pres `apssh delete-keys --yes` a overime uspech.
    CHECK(tmp.deletePlatformKeys() == 0);
}

TEST_CASE("cli_security: M-23 start apssh vynuti 0700 na profilu, 0600 na ap.json/ap.log a odmitne symlinky") {
#if defined(APSSH_ENABLE_TEST_HOOKS)
    constexpr bool kNeedsHwCleanup = false;
#else
    constexpr bool kNeedsHwCleanup = true;
#endif
    TempCliProfile tmp("m23_perms", kNeedsHwCleanup);

    // 1. Prvni spusteni zalozi profil 0700 a soubory ap.json / ap.log s pravy 0600.
    CliResult res = runApssh({"--profile", tmp.profile.generic_string(), "--name", "PermTest", "--lang", "en", "status"});
    CAPTURE(res.err);
    REQUIRE(res.code == 0);
    CHECK(io::isPrivateDirectory(tmp.profile.generic_string()).valueOr(false));
    CHECK(io::isPrivateFile((tmp.profile / "ap.json").generic_string()).valueOr(false));
    CHECK(io::isPrivateFile((tmp.profile / "ap.log").generic_string()).valueOr(false));

#if !defined(_WIN32)
    // 2. Uvolnena prava (0755 slozka, 0644 ap.json a ap.log) se pri dalsim startu zprisni zpet na 0700 / 0600.
    std::error_code ec;
    std::filesystem::permissions(tmp.profile,
                                 std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                                     std::filesystem::perms::others_read,
                                 ec);
    std::filesystem::permissions(tmp.profile / "ap.json",
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                     std::filesystem::perms::group_read | std::filesystem::perms::others_read,
                                 ec);
    std::filesystem::permissions(tmp.profile / "ap.log",
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                     std::filesystem::perms::group_read | std::filesystem::perms::others_read,
                                 ec);
    CHECK_FALSE(io::isPrivateFile((tmp.profile / "ap.json").generic_string()).valueOr(true));

    res = runApssh({"--profile", tmp.profile.generic_string(), "status"});
    REQUIRE(res.code == 0);
    CHECK(io::isPrivateDirectory(tmp.profile.generic_string()).valueOr(false));
    CHECK(io::isPrivateFile((tmp.profile / "ap.json").generic_string()).valueOr(false));
    CHECK(io::isPrivateFile((tmp.profile / "ap.log").generic_string()).valueOr(false));

    // 3. Symlink na ap.json MUSI selhat fail-closed s navratovym kodem profilu (4)!
    const std::filesystem::path fake_target = tmp.base / "outside.json";
    {
        std::ofstream f(fake_target);
        f << "{}\n";
    }
    std::filesystem::remove(tmp.profile / "ap.json", ec);
    std::filesystem::create_symlink(fake_target, tmp.profile / "ap.json", ec);
    REQUIRE_FALSE(ec);

    const CliResult symlink_json = runApssh({"--profile", tmp.profile.generic_string(), "status"});
    CHECK(symlink_json.code == 4);

    // 4. Symlink na ap.log MUSI rovnez selhat fail-closed s kodem 4!
    std::filesystem::remove(tmp.profile / "ap.json", ec);
    std::filesystem::remove(tmp.profile / "ap.log", ec);
    std::filesystem::create_symlink(fake_target, tmp.profile / "ap.log", ec);
    REQUIRE_FALSE(ec);

    const CliResult symlink_log = runApssh({"--profile", tmp.profile.generic_string(), "status"});
    CHECK(symlink_log.code == 4);
#endif
}

#if !defined(APSSH_ENABLE_TEST_HOOKS)
TEST_CASE("cli_security: L-32, L-33, M-01 produkcni binarka odmita cizi realm, connect (apsshtest) i GUI capture flagy") {
    TempCliProfile tmp("prod_gates", /*with_platform_keys=*/true);

    // L-32: --realm jiny nez "apssh" je odmitnut s kExitUsage (2).
    const CliResult bad_realm = runApssh({"--profile", tmp.profile.generic_string(), "--realm", "apchat", "status"});
    CHECK(bad_realm.code == 2);

    // L-32: Podvrzeni realmu pres AP_REALM v prostredi je rovnez odmitnuto s kExitUsage (2).
    const CliResult env_realm = runApssh({"--profile", tmp.profile.generic_string(), "status"},
                                         {{"AP_REALM", "apchat"}});
    CHECK(env_realm.code == 2);

    // L-33: Neautentizovany `apssh connect` (apsshtest) v produkci neexistuje (kExitUsage = 2).
    const CliResult raw_connect = runApssh({"--profile", tmp.profile.generic_string(), "connect", "peer", "--echo"});
    CHECK(raw_connect.code == 2);

    // M-01 / H-11: Testovaci zachytavaci parametry GUI jsou v produkci odmitnuty (kExitUsage = 2).
    CHECK(runApssh({"--profile", tmp.profile.generic_string(), "gui", "--hidden"}).code == 2);
    CHECK(runApssh({"--profile", tmp.profile.generic_string(), "gui", "--frames", "2"}).code == 2);
    CHECK(runApssh({"--profile", tmp.profile.generic_string(), "gui", "--screenshot", "/tmp/x.png"}).code == 2);
}
#endif

#if !defined(_WIN32)
TEST_CASE("cli_security: M-26 SIGTERM a SIGINT behem behu apssh ciste uvolni profil bez sirotcich procesu") {
#  if defined(APSSH_ENABLE_TEST_HOOKS)
    constexpr bool kNeedsHwCleanup = false;
#  else
    constexpr bool kNeedsHwCleanup = true;
#  endif
    for (int sig : {SIGTERM, SIGINT}) {
        CAPTURE(sig);
        TempCliProfile tmp(sig == SIGTERM ? "m26_term" : "m26_int", kNeedsHwCleanup);

        process::ProcessSpec spec;
        spec.search_path = false;
        spec.open_stdin = true;   // zustane cekat na interaktivnim vstupu `apssh setup`
        spec.args = {APSSH_PROGRAM_PATH, "--profile", tmp.profile.generic_string(), "--lang", "en", "setup"};
#  if defined(APSSH_ENABLE_TEST_HOOKS)
        spec.env.emplace_back("APSSH_TEST_SOFTWARE_KEYS", "1");
#  endif

        process::Process proc;
        REQUIRE(proc.start(spec).ok());
        StringSink sink;
        const auto wait_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < wait_deadline &&
               sink.out.find("Step 1/4") == std::string::npos) {
            (void)proc.pumpBytes(&sink, 50);
        }
        REQUIRE_MESSAGE(sink.out.find("Step 1/4") != std::string::npos, sink.err);

        // Posleme signal primo procesu apssh -> musi okamzite odvinout zasobnik a uvolnit ap.lock.
        const int64_t pid = proc.pid();
        REQUIRE(pid > 0);
        REQUIRE(::kill(static_cast<pid_t>(pid), sig) == 0);

        while (proc.pumpBytes(&sink, 50)) {
        }
        const process::ProcessExit ex = proc.exitInfo();
        CHECK(ex.code == 128 + sig);

        // Zamek ap.lock je ciste uvolnen (novy proces ho ihned ziska).
        auto lock_res = io::FileLock::acquire((tmp.profile / "ap.lock").generic_string());
        CHECK(lock_res.ok());
    }
}
#endif

#endif  // defined(APSSH_PROGRAM_PATH)
