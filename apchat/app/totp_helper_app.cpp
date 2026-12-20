// @component apchat-totp-helper
// @purpose   Implementace izolovaneho TOTP trezoru apchat-totp-helper (PlatformVaultKeyPort C-08, FileLock H-13, 90s auto-lock a lock pri minimalizaci M-45, chranena schranka M-42, zivy QR skener z webkamery vcetne plynuleho Multi-QR M-38, CS/EN lokalizace a uzke --ipc-stdio M-15).
// @depends   core, crypto, io, util, view, gui, apchat_totp
// @thread    gui
#include "totp_helper_app.h"

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/utf8_path.h>
#include <ithaca/view/qr_code.h>
#include <ithaca/view/qr_decode.h>
#include <ithaca/view/widgets_ext.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <thread>

namespace apchat::totp_helper {

namespace {

using Json = nlohmann::json;

uint64_t currentUnixMs() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto ms  = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ull;
}

uint64_t steadyNowMs() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto ms  = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ull;
}

std::string bytesToHex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

bool parseHexFixed(std::string_view hex, uint8_t* out, size_t expected_bytes) noexcept {
    if (hex.size() != expected_bytes * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < expected_bytes; ++i) {
        const int hi = nibble(hex[2 * i]);
        const int lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

void wipeString(std::string& s) noexcept {
    if (!s.empty()) {
        ithaca::crypto::secureZero(s.data(), s.size());
        s.clear();
    }
}

void wipeJsonStrings(Json& j) noexcept {
    if (j.is_string()) {
        auto& s = j.get_ref<std::string&>();
        if (!s.empty()) ithaca::crypto::secureZero(s.data(), s.size());
    } else if (j.is_object()) {
        for (auto& [_, v] : j.items()) wipeJsonStrings(v);
    } else if (j.is_array()) {
        for (auto& v : j) wipeJsonStrings(v);
    }
}

std::string toLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

std::string trimAscii(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) sv.remove_suffix(1);
    return std::string(sv);
}

std::string stripPortFromHost(std::string_view raw) {
    std::string s = trimAscii(raw);
    if (s.rfind("https://", 0) == 0) s.erase(0, 8);
    else if (s.rfind("http://", 0) == 0) s.erase(0, 7);
    else if (s.rfind("wss://", 0) == 0) s.erase(0, 6);
    else if (s.rfind("ws://", 0) == 0) s.erase(0, 5);
    const auto slash = s.find('/');
    if (slash != std::string::npos) s.resize(slash);
    if (!s.empty() && s.front() == '[') {
        const auto close_b = s.find(']');
        if (close_b != std::string::npos && close_b > 1) return s.substr(1, close_b - 1);
    }
    const auto colon = s.rfind(':');
    if (colon != std::string::npos && colon > 0) {
        bool all_digits = (colon + 1 < s.size());
        for (size_t i = colon + 1; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') {
                all_digits = false;
                break;
            }
        }
        if (all_digits) s.resize(colon);
    }
    return s;
}

std::string formatSixDigitsSpaced(std::string_view code) {
    if (code.size() == 6) {
        std::string out;
        out.reserve(7);
        out.append(code.substr(0, 3));
        out.push_back(' ');
        out.append(code.substr(3, 3));
        return out;
    }
    return std::string(code);
}

int findCalmThemeIndex(ithaca::gui::ThemeId id) noexcept {
    for (int i = 0; i < 8; ++i) {
        if (kCalmThemes[i].id == id) return i;
    }
    return 0;
}

bool hasAlwaysForbiddenKey(const Json& obj) {
    static constexpr std::string_view kForbiddenKeys[] = {
        "pin", "old_pin", "new_pin", "pin6", "passphrase",
        "seed", "qr_key", "qr_key_hex", "now_sec", "now_ms",
    };
    for (const auto& [k, _] : obj.items()) {
        for (std::string_view bad : kForbiddenKeys) {
            if (k == bad) return true;
        }
    }
    return false;
}

bool matchesGatewayEntry(const apchat::totp::TotpEntryInfo& info,
                         std::string_view                   host_lower,
                         std::string_view                   account_lower,
                         int&                               out_score) noexcept {
    const std::string iss = toLowerAscii(info.issuer);
    const std::string acc = toLowerAscii(info.account);

    int score = 0;
    if (!host_lower.empty()) {
        if (iss == host_lower) {
            score += 40;
        } else if (iss.find(host_lower) != std::string::npos || acc.find(host_lower) != std::string::npos) {
            score += 25;
        } else if (iss == "ap relay gateway" && account_lower.empty()) {
            score += 10;
        } else {
            return false;
        }
    }
    if (!account_lower.empty()) {
        if (acc == account_lower) {
            score += 40;
        } else if (acc.find(account_lower) != std::string::npos) {
            score += 25;
        } else {
            return false;
        }
    }
    if (host_lower.empty() && account_lower.empty()) {
        return false;
    }
    out_score = score;
    return score > 0;
}

}  // namespace

std::string defaultTotpVaultPath() {
    const char* env_dir = std::getenv(ithaca::util::kConfigDirEnv);  // NOLINT(concurrency-mt-unsafe)
    std::string base    = (env_dir != nullptr && env_dir[0] != '\0')
                              ? std::string(env_dir)
                              : ithaca::util::defaultConfigDirCandidates(ithaca::util::ConfigDirScope::Local).primary;
    if (base.empty()) return "apchat.totp.vault";
    const auto dir = ithaca::util::u8path(base) / "apchat-totp";
    (void)ithaca::io::ensurePrivateDirectory(ithaca::util::u8str(dir));
    return ithaca::util::u8str(dir / "apchat.totp.vault");
}

ithaca::Result<std::unique_ptr<ithaca::io::FileLock>> acquireTotpInstanceLock(const std::string& vault_path) {
    if (vault_path.empty()) {
        return ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "vault_path must not be empty");
    }
    std::filesystem::path vp = ithaca::util::u8path(vault_path);
    std::filesystem::path dir = vp.parent_path();
    if (dir.empty()) {
        std::error_code ec;
        dir = std::filesystem::current_path(ec);
        if (ec) return ithaca::makeError(ithaca::ErrorCode::Io, "cannot resolve vault directory");
    } else {
        if (const ithaca::Status st = ithaca::io::ensurePrivateDirectory(ithaca::util::u8str(dir)); !st.ok()) {
            return st;
        }
    }
    const std::string lock_path = ithaca::util::u8str(dir / "apchat.totp.lock");
    return ithaca::io::FileLock::acquire(lock_path);
}

std::string handleTotpIpcLine(apchat::totp::TotpVault&     vault,
                              const std::string&           vault_path,
                              std::string_view             json_line,
                              const std::function<void()>& on_open_ui,
                              const std::function<void()>& on_vault_mutated) {
    if (json_line.empty() || json_line.size() > 4096) {
        return Json{{"ok", false}, {"error", "invalid_request"}}.dump();
    }

    Json req = Json::parse(json_line.begin(), json_line.end(), nullptr, /*allow_exceptions=*/false);
    if (req.is_discarded() || !req.is_object()) {
        return Json{{"ok", false}, {"error", "invalid_json"}}.dump();
    }

    Json resp = Json::object();
    if (auto id_it = req.find("id"); id_it != req.end() && (id_it->is_number_integer() || id_it->is_string())) {
        resp["id"] = *id_it;
    }

    if (hasAlwaysForbiddenKey(req)) {
        wipeJsonStrings(req);
        resp["ok"]    = false;
        resp["error"] = "forbidden_field";
        return resp.dump();
    }

    const auto cmd_it = req.find("cmd");
    if (cmd_it == req.end() || !cmd_it->is_string()) {
        wipeJsonStrings(req);
        resp["ok"]    = false;
        resp["error"] = "missing_cmd";
        return resp.dump();
    }
    const std::string cmd = cmd_it->get<std::string>();

    // Vsechny prikazy krome store_gateway_totp maji prisny zakaz otpauth/uri/secret poli.
    if (cmd != "store_gateway_totp") {
        for (const char* k : {"otpauth", "otpauth_uri", "uri", "secret"}) {
            if (req.contains(k)) {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "forbidden_field";
                return resp.dump();
            }
        }
    }

    if (cmd == "status") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        std::error_code ec;
        const bool exists   = std::filesystem::is_regular_file(ithaca::util::u8path(vault_path), ec);
        const bool unlocked = vault.isUnlocked();
        size_t entry_count  = 0;
        if (unlocked) {
            auto entries = vault.listEntries();
            if (entries.ok()) entry_count = entries.value().size();
        }
        const uint64_t now_ms     = currentUnixMs();
        const uint64_t lockout_ms = vault.lockoutUntilMs();
        const uint64_t rem_ms     = (lockout_ms > now_ms) ? (lockout_ms - now_ms) : 0ull;

        resp["ok"]                   = true;
        resp["initialized"]          = exists;
        resp["exists"]               = exists;
        resp["unlocked"]             = unlocked;
        resp["entry_count"]          = entry_count;
        resp["failed_attempts"]      = vault.failedAttempts();
        resp["backoff_remaining_ms"] = rem_ms;
        return resp.dump();
    }

    if (cmd == "open_ui") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        std::error_code ec;
        const bool exists = std::filesystem::is_regular_file(ithaca::util::u8path(vault_path), ec);
        if (on_open_ui) on_open_ui();
        resp["ok"]          = true;
        resp["initialized"] = exists;
        resp["unlocked"]    = vault.isUnlocked();
        return resp.dump();
    }

    if (cmd == "store_gateway_totp") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id" && k != "host" && k != "issuer" && k != "account" &&
                k != "otpauth_uri" && k != "secret") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        if (!vault.isUnlocked()) {
            wipeJsonStrings(req);
            resp["ok"]    = false;
            resp["error"] = "vault_locked";
            return resp.dump();
        }

        const std::string host = req.contains("host") && req["host"].is_string()
                                     ? stripPortFromHost(req["host"].get<std::string>())
                                     : std::string();
        const std::string issuer = req.contains("issuer") && req["issuer"].is_string()
                                       ? trimAscii(req["issuer"].get<std::string>())
                                       : host;
        const std::string account = req.contains("account") && req["account"].is_string()
                                        ? trimAscii(req["account"].get<std::string>())
                                        : std::string();
        std::string otpauth_uri = req.contains("otpauth_uri") && req["otpauth_uri"].is_string()
                                      ? req["otpauth_uri"].get<std::string>()
                                      : std::string();
        std::string b32_secret = req.contains("secret") && req["secret"].is_string()
                                     ? req["secret"].get<std::string>()
                                     : std::string();
        wipeJsonStrings(req);

        ithaca::Result<apchat::totp::TotpEntryInfo> stored =
            ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "missing totp payload");

        if (!otpauth_uri.empty()) {
            auto parsed = apchat::totp::parseOtpAuthUri(otpauth_uri);
            wipeString(otpauth_uri);
            wipeString(b32_secret);
            if (!parsed.ok()) {
                resp["ok"]    = false;
                resp["error"] = "invalid_otpauth_uri";
                return resp.dump();
            }
            apchat::totp::TotpEntry entry = std::move(parsed.value());
            if (!issuer.empty()) entry.issuer = issuer;
            if (!account.empty()) entry.account = account;
            stored = vault.addOrDeduplicateEntry(std::move(entry));
        } else if (!b32_secret.empty() && !issuer.empty() && !account.empty()) {
            auto decoded = apchat::totp::decodeBase32Secret(b32_secret);
            wipeString(otpauth_uri);
            wipeString(b32_secret);
            if (!decoded.ok() || decoded.value().empty()) {
                resp["ok"]    = false;
                resp["error"] = "invalid_base32_secret";
                return resp.dump();
            }
            apchat::totp::TotpEntry entry;
            entry.issuer    = issuer;
            entry.account   = account;
            entry.algorithm = apchat::totp::TotpAlgorithm::Sha1;
            entry.digits    = 6;
            entry.period    = 30;
            entry.secret    = std::move(decoded.value());
            stored = vault.addOrDeduplicateEntry(std::move(entry));
        } else {
            wipeString(otpauth_uri);
            wipeString(b32_secret);
            resp["ok"]    = false;
            resp["error"] = "missing_fields";
            return resp.dump();
        }

        if (!stored.ok() || !vault.save().ok()) {
            resp["ok"]    = false;
            resp["error"] = "store_failed";
            return resp.dump();
        }
        if (on_vault_mutated) on_vault_mutated();
        resp["ok"]      = true;
        resp["issuer"]  = stored.value().issuer;
        resp["account"] = stored.value().account;
        return resp.dump();
    }

    if (cmd == "autofill_code") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id" && k != "host" && k != "issuer" && k != "account") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        if (!vault.isUnlocked()) {
            resp["ok"]    = false;
            resp["error"] = "vault_locked";
            return resp.dump();
        }
        std::string host_or_issuer;
        if (req.contains("host") && req["host"].is_string()) {
            host_or_issuer = stripPortFromHost(req["host"].get<std::string>());
        } else if (req.contains("issuer") && req["issuer"].is_string()) {
            host_or_issuer = stripPortFromHost(req["issuer"].get<std::string>());
        }
        const std::string account = req.contains("account") && req["account"].is_string()
                                        ? trimAscii(req["account"].get<std::string>())
                                        : std::string();
        const std::string host_l = toLowerAscii(host_or_issuer);
        const std::string acc_l  = toLowerAscii(account);

        auto entries = vault.listEntries();
        if (!entries.ok()) {
            resp["ok"]    = false;
            resp["error"] = "vault_locked";
            return resp.dump();
        }

        int best_score = 0;
        std::optional<apchat::totp::TotpEntryId> best_id;
        for (const auto& info : entries.value()) {
            int score = 0;
            if (matchesGatewayEntry(info, host_l, acc_l, score) && score > best_score) {
                best_score = score;
                best_id    = info.id;
            }
        }
        if (!best_id.has_value()) {
            resp["ok"]    = false;
            resp["error"] = "not_found";
            return resp.dump();
        }

        const uint64_t now_sec = currentUnixMs() / 1000ull;
        auto code_res = vault.generateCode(*best_id, now_sec);
        if (!code_res.ok()) {
            resp["ok"]    = false;
            resp["error"] = "generate_failed";
            return resp.dump();
        }
        resp["ok"]   = true;
        resp["code"] = code_res.value();
        wipeString(code_res.value());
        return resp.dump();
    }

    if (cmd == "lock") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        vault.lock();
        if (on_vault_mutated) on_vault_mutated();
        resp["ok"]       = true;
        resp["unlocked"] = false;
        return resp.dump();
    }

    if (cmd == "verify_code") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id" && k != "code" && k != "entry_id") {
                wipeJsonStrings(req);
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        auto code_it = req.find("code");
        if (code_it == req.end() || !code_it->is_string()) {
            wipeJsonStrings(req);
            resp["ok"]    = false;
            resp["error"] = "invalid_code";
            return resp.dump();
        }

        std::string code = code_it->get<std::string>();
        wipeJsonStrings(req);

        std::string entry_id_hex;
        if (auto eid_it = req.find("entry_id"); eid_it != req.end()) {
            if (!eid_it->is_string()) {
                wipeString(code);
                resp["ok"]    = false;
                resp["error"] = "invalid_entry_id";
                return resp.dump();
            }
        }

        if (!vault.isUnlocked()) {
            wipeString(code);
            resp["ok"]    = false;
            resp["error"] = "vault_locked";
            return resp.dump();
        }

        auto matched = vault.verifyCurrentCode(nullptr, code);
        wipeString(code);
        if (!matched.ok()) {
            resp["ok"]    = false;
            resp["error"] = "invalid_code";
            return resp.dump();
        }

        resp["ok"]      = true;
        resp["matched"] = matched.value();
        resp["valid"]   = matched.value();
        return resp.dump();
    }

    wipeJsonStrings(req);
    resp["ok"]    = false;
    resp["error"] = "forbidden_command";
    return resp.dump();
}

int runTotpIpcStdioLoop(const std::string&         vault_path,
                        apchat::totp::VaultOptions vault_options,
                        std::string                language,
                        int                        gui_argc,
                        char**                     gui_argv) {
    auto instance_lock = acquireTotpInstanceLock(vault_path);
    if (!instance_lock.ok()) {
        std::cout << Json{{"ok", false}, {"error", "vault_busy"}}.dump() << '\n' << std::flush;
        return 4;
    }

    auto shared = std::make_shared<SharedVaultState>(vault_path, vault_options);
    std::atomic<bool> open_ui_requested{false};
    auto on_open_ui = [&open_ui_requested]() {
        open_ui_requested.store(true, std::memory_order_release);
    };
    auto on_mutated = [shared]() {
        shared->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
    };

    std::string line;
    while (!open_ui_requested.load(std::memory_order_acquire) && std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;
        std::string response;
        {
            std::lock_guard<std::mutex> lk(shared->mutex);
            response = handleTotpIpcLine(shared->vault, vault_path, line, on_open_ui, on_mutated);
        }
        ithaca::crypto::secureZero(line.data(), line.size());
        line.clear();
        std::cout << response << '\n' << std::flush;
    }

    if (!open_ui_requested.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(shared->mutex);
        shared->vault.lock();
        return 0;
    }

    // Pokracujici IPC ctecka na pozadi sdili tentyz odemceny TotpVault s GUI oknem na hlavnim vlakne!
    auto ipc_alive = std::make_shared<std::atomic<bool>>(true);
    std::thread ipc_reader([shared, vault_path, ipc_alive]() {
        auto mutated = [shared]() {
            shared->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
        };
        std::string bg_line;
        while (ipc_alive->load(std::memory_order_acquire) && std::getline(std::cin, bg_line)) {
            while (!bg_line.empty() && (bg_line.back() == '\r' || bg_line.back() == '\n')) bg_line.pop_back();
            if (bg_line.empty()) continue;
            std::string response;
            {
                std::lock_guard<std::mutex> lk(shared->mutex);
                response = handleTotpIpcLine(shared->vault, vault_path, bg_line, {}, mutated);
            }
            ithaca::crypto::secureZero(bg_line.data(), bg_line.size());
            bg_line.clear();
            std::cout << response << '\n' << std::flush;
        }
    });
    ipc_reader.detach();

    ithaca::gui::AppSpec spec;
    spec.app_id     = "apchat-totp-helper";
    spec.title      = (language == "en") ? "APChat — Isolated TOTP Vault" : "APChat — Izolovaný TOTP trezor";
    spec.width      = 940;
    spec.height     = 660;
    spec.min_width  = 680;
    spec.min_height = 480;
    spec.theme      = ithaca::gui::ThemeId::TerracottaDark;
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    spec.allow_test_capture_hooks = true;
#else
    spec.allow_test_capture_hooks = false;
#endif

    TotpHelperConfig cfg;
    cfg.vault_path    = vault_path;
    cfg.vault_options = vault_options;
    cfg.language      = language;
    cfg.initial_theme = spec.theme;
    cfg.shared_vault  = shared;

    static char fallback_arg0[] = "apchat-totp-helper";
    char* fallback_argv[2]      = {fallback_arg0, nullptr};
    const int rc = ithaca::gui::runApp(
        spec,
        [cfg](ithaca::gui::AppServices& services) {
            return std::make_unique<TotpHelperApp>(services, cfg);
        },
        gui_argv != nullptr ? gui_argc : 1,
        gui_argv != nullptr ? gui_argv : fallback_argv);

    ipc_alive->store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(shared->mutex);
        shared->vault.lock();
    }
    return rc;
}

// ---- TotpHelperApp (GUI rezim nad ithaca::gui + ithaca::view) ------------------------------------

TotpHelperApp::TotpHelperApp(ithaca::gui::AppServices& services, TotpHelperConfig config)
    : services_(services),
      vault_path_(config.vault_path.empty() ? defaultTotpVaultPath() : std::move(config.vault_path)),
      lang_(config.language == "en" ? "en" : "cs"),
      shared_state_(config.shared_vault
                        ? std::move(config.shared_vault)
                        : std::make_shared<SharedVaultState>(vault_path_, config.vault_options)),
      theme_index_(findCalmThemeIndex(config.initial_theme)),
      last_activity_steady_ms_(steadyNowMs()) {
    const auto parent = ithaca::util::u8path(vault_path_).parent_path();
    if (!parent.empty()) {
        (void)ithaca::io::ensurePrivateDirectory(ithaca::util::u8str(parent));
    }
    backup_file_path_ = vault_path_ + ".aptotp";

    (void)services_.setScreenCaptureProtected(true);
    screen_capture_protected_ = true;

    refreshVaultFileState();
}

TotpHelperApp::~TotpHelperApp() {
    closeCameraScanner();
    wipeSensitiveInputs();
    if (shared_state_) {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        shared_state_->vault.lock();
    }
}

bool TotpHelperApp::isVaultUnlocked() const noexcept {
    if (!shared_state_) return false;
    std::lock_guard<std::mutex> lk(shared_state_->mutex);
    return shared_state_->vault.isUnlocked();
}

void TotpHelperApp::recordUserActivity() noexcept {
    last_activity_steady_ms_ = steadyNowMs();
}

void TotpHelperApp::lockVaultInternal(const char* cs_reason, const char* en_reason) noexcept {
    closeCameraScanner();
    wipeSensitiveInputs();
    if (shared_state_) {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        shared_state_->vault.lock();
    }
    if (cs_reason != nullptr && en_reason != nullptr) {
        status_message_  = tr(cs_reason, en_reason);
        status_is_error_ = false;
    }
}

void TotpHelperApp::wipeSensitiveInputs() noexcept {
    wipeString(pin_input_);
    wipeString(pin_confirm_input_);
    wipeString(otpauth_uri_input_);
    wipeString(manual_base32_input_);
    wipeString(backup_passphrase_);
    wipeString(qr_pin6_input_);
    wipeString(qr_export_key_hex_);
    wipeString(qr_import_frame_input_);
    wipeString(qr_import_key_hex_);
    wipeString(qr_import_pin6_);
    wipeString(last_qr_payload_);
    for (auto& frame : qr_export_frames_) wipeString(frame);
    qr_export_frames_.clear();
    for (auto& row : live_codes_) wipeString(row.code);
    live_codes_.clear();
}

void TotpHelperApp::openCameraScanner(CameraTarget target) {
    recordUserActivity();
    closeCameraScanner();
    camera_target_ = target;
    camera_fallback_msg_.clear();
    wipeString(last_qr_payload_);

    const auto devices = ithaca::gui::CameraCapture::listDevices();
    if (devices.empty()) {
        camera_fallback_msg_ = tr(
            "Kamera není k dispozici. Zadejte prosím Base32 klíč / otpauth:// URI ručně nebo importujte soubor .aptotp.",
            "No camera detected. Please enter the Base32 secret / otpauth:// URI manually or import an .aptotp file.");
        return;
    }

    const ithaca::Status st = camera_.open(0, 640, 480);
    if (!st.ok() || camera_.permission() == ithaca::gui::CameraPermission::Denied) {
        camera_.close();
        camera_fallback_msg_ = tr(
            "Přístup ke kameře byl odepřen nebo kameru nelze otevřít. Použijte ruční zadání Base32 klíče nebo soubor .aptotp.",
            "Camera permission was denied or camera could not be opened. Use manual Base32 input or an .aptotp file.");
        return;
    }
    camera_open_ = true;
}

void TotpHelperApp::closeCameraScanner() noexcept {
    if (camera_.isOpen()) {
        camera_.close();
    }
    camera_open_           = false;
    synthetic_camera_open_ = false;
    camera_target_         = CameraTarget::None;
    wipeString(last_qr_payload_);
    if (camera_tex_.valid()) {
        services_.images().release(camera_tex_);
        camera_tex_ = ithaca::view::ImageId{};
    }
    if (!camera_rgba_.pixels.empty()) {
        ithaca::crypto::secureZero(camera_rgba_.pixels.data(), camera_rgba_.pixels.size());
        camera_rgba_ = ithaca::io::Image{};
    }
}

void TotpHelperApp::handleDecodedQrPayload(std::string payload) {
    if (payload.empty() || payload == last_qr_payload_) {
        wipeString(payload);
        return;
    }
    wipeString(last_qr_payload_);
    last_qr_payload_ = payload;
    recordUserActivity();

    // 1. Jednotlivy otpauth://totp/... QR kod -> ulozit deduplikovane a IHNED zavrit kameru.
    if (payload.rfind("otpauth://totp/", 0) == 0 || payload.rfind("OTPAUTH://TOTP/", 0) == 0) {
        wipeString(payload);
        ithaca::Result<apchat::totp::TotpEntryInfo> imp =
            ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
        bool saved_ok = false;
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            imp = shared_state_->vault.importUri(last_qr_payload_);
            if (imp.ok()) {
                saved_ok = shared_state_->vault.save().ok();
            }
        }
        wipeString(last_qr_payload_);
        if (imp.ok() && saved_ok) {
            closeCameraScanner();
            refreshLiveCodes(currentUnixMs() / 1000ull);
            active_tab_      = 0;
            status_message_  = tr("QR kód naskenován a účet bezpečně uložen do TOTP trezoru.",
                                  "QR code scanned and account securely saved to TOTP vault.");
            status_is_error_ = false;
        } else {
            status_message_  = tr("Naskenovaný otpauth:// QR kód je neplatný.",
                                  "Scanned otpauth:// QR code is invalid.");
            status_is_error_ = true;
        }
        return;
    }

    // 2. Multi-QR ramec (AQ1... Base45): sbirat 1/N .. N/N plynule BEZ zavirani po 1. ramci (M-38)!
    const ithaca::Status st = qr_assembler_.addFrame(payload);
    wipeString(payload);
    if (st.ok()) {
        const size_t got   = qr_assembler_.receivedCount();
        const size_t total = qr_assembler_.totalCount();
        if (qr_assembler_.isComplete()) {
            closeCameraScanner();
            active_tab_ = 3;
            status_message_ =
                (lang_ == "en")
                    ? ("All " + std::to_string(got) + " / " + std::to_string(total) +
                       " Multi-QR frames scanned. Enter K_qr and 6-digit PIN to complete import.")
                    : ("Všech " + std::to_string(got) + " / " + std::to_string(total) +
                       " Multi-QR rámců naskenováno. Zadejte K_qr a 6místný PIN pro dokončení importu.");
            status_is_error_ = false;
        } else {
            status_message_ =
                (lang_ == "en")
                    ? ("Frame " + std::to_string(got) + " / " + std::to_string(total) +
                       " scanned — point the camera at the next QR frame…")
                    : ("Rámec " + std::to_string(got) + " / " + std::to_string(total) +
                       " naskenován — namiřte kameru na další QR rámec…");
            status_is_error_ = false;
        }
    }
}

void TotpHelperApp::pollAndDecodeCameraFrame() {
    if (!camera_open_ || !camera_.isOpen()) return;
    if (camera_.permission() == ithaca::gui::CameraPermission::Denied) {
        closeCameraScanner();
        camera_fallback_msg_ = tr(
            "Přístup ke kameře byl odepřen v nastavení systému. Použijte ruční zadání Base32 klíče nebo soubor .aptotp.",
            "Camera permission was denied in OS settings. Use manual Base32 input or an .aptotp file.");
        return;
    }
    if (!camera_.pollFrame(camera_rgba_)) return;
    if (camera_rgba_.width <= 0 || camera_rgba_.height <= 0 || camera_rgba_.pixels.empty()) return;

    if (!camera_tex_.valid()) {
        if (auto created = services_.images().create(camera_rgba_); created.ok()) {
            camera_tex_ = created.value();
        }
    } else {
        (void)services_.images().update(camera_tex_, camera_rgba_);
    }

    auto decoded = ithaca::view::decodeQrImageRgba(
        camera_rgba_.pixels.data(), camera_rgba_.width, camera_rgba_.height, camera_rgba_.width * 4);
    if (decoded.ok()) {
        handleDecodedQrPayload(std::move(decoded.value()));
    }
}

void TotpHelperApp::refreshVaultFileState() {
    std::error_code ec;
    vault_exists_ = std::filesystem::is_regular_file(ithaca::util::u8path(vault_path_), ec);
}

void TotpHelperApp::refreshLiveCodes(uint64_t now_sec) {
    std::vector<LiveCodeRow> updated;
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        if (!shared_state_->vault.isUnlocked()) {
            for (auto& row : live_codes_) wipeString(row.code);
            live_codes_.clear();
            return;
        }
        auto entries = shared_state_->vault.listEntries();
        if (!entries.ok()) return;

        updated.reserve(entries.value().size());
        for (const auto& info : entries.value()) {
            auto code_res = shared_state_->vault.generateCode(info.id, now_sec);
            if (!code_res.ok()) continue;
            const uint32_t period = info.period > 0 ? info.period : 30u;
            LiveCodeRow row;
            row.id            = info.id;
            row.id_hex        = bytesToHex(info.id);
            row.issuer        = info.issuer;
            row.account       = info.account;
            row.code          = std::move(code_res.value());
            row.period        = period;
            row.remaining_sec = static_cast<uint32_t>(period - (now_sec % period));
            updated.push_back(std::move(row));
        }
    }
    for (auto& old_row : live_codes_) wipeString(old_row.code);
    live_codes_       = std::move(updated);
    last_refresh_sec_ = now_sec;
}

#if defined(APCHAT_BUILDING_GUI_TESTS)
ithaca::Status TotpHelperApp::createVaultWithPin(std::string_view pin) {
    recordUserActivity();
    ithaca::Status st;
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        st = shared_state_->vault.createWithPin(pin);
    }
    refreshVaultFileState();
    if (st.ok()) refreshLiveCodes(currentUnixMs() / 1000ull);
    return st;
}

ithaca::Status TotpHelperApp::unlockVaultWithPin(std::string_view pin) {
    recordUserActivity();
    ithaca::Status st;
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        st = shared_state_->vault.unlockWithPinNow(pin);
    }
    if (st.ok()) refreshLiveCodes(currentUnixMs() / 1000ull);
    return st;
}

ithaca::Status TotpHelperApp::addOtpAuthUri(std::string_view uri) {
    recordUserActivity();
    auto parsed = apchat::totp::parseOtpAuthUri(uri);
    if (!parsed.ok()) return parsed.error();
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        if (const ithaca::Status st = shared_state_->vault.addEntry(std::move(parsed.value())); !st.ok()) return st;
        if (const ithaca::Status st = shared_state_->vault.save(); !st.ok()) return st;
    }
    refreshLiveCodes(currentUnixMs() / 1000ull);
    return ithaca::okStatus();
}

ithaca::Status TotpHelperApp::startMultiQrExport(std::string_view pin6) {
    recordUserActivity();
    ithaca::Result<std::vector<apchat::totp::TotpEntry>> entries =
        ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        entries = shared_state_->vault.exportEntries();
    }
    if (!entries.ok()) return entries.error();
    apchat::totp::MultiQrExportOptions opts;
    opts.allow_fast_kdf_for_tests = true;
    opts.kdf.mem_kib              = 1024;
    opts.kdf.iterations           = 1;
    auto exp = apchat::totp::exportMultiQr(entries.value(), pin6, opts);
    if (!exp.ok()) return exp.error();
    qr_export_transfer_hex_ = bytesToHex(exp.value().transfer_id);
    qr_export_key_hex_      = bytesToHex(exp.value().qr_key.view());
    qr_export_frames_       = std::move(exp.value().qr_frames);
    qr_export_index_        = 0;
    active_tab_             = 3;
    return ithaca::okStatus();
}

void TotpHelperApp::openSyntheticCamera(int target_tab) {
    recordUserActivity();
    closeCameraScanner();
    synthetic_camera_open_ = true;
    camera_target_         = (target_tab == 3) ? CameraTarget::MultiQr : CameraTarget::AddAccount;
    active_tab_            = target_tab;
}

ithaca::Status TotpHelperApp::feedCameraRgbaFrame(const ithaca::io::Image& rgba_frame) {
    if (!synthetic_camera_open_ && !camera_open_) {
        return ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "camera is not open");
    }
    camera_rgba_ = rgba_frame;
    if (!camera_tex_.valid()) {
        if (auto created = services_.images().create(camera_rgba_); created.ok()) {
            camera_tex_ = created.value();
        }
    } else {
        (void)services_.images().update(camera_tex_, camera_rgba_);
    }
    auto decoded = ithaca::view::decodeQrImageRgba(
        camera_rgba_.pixels.data(), camera_rgba_.width, camera_rgba_.height, camera_rgba_.width * 4);
    if (!decoded.ok()) return decoded.error();
    handleDecodedQrPayload(std::move(decoded.value()));
    return ithaca::okStatus();
}

void TotpHelperApp::simulateInactivityMs(uint64_t elapsed_ms) {
    const uint64_t now_s = steadyNowMs();
    last_activity_steady_ms_ = (now_s > elapsed_ms) ? (now_s - elapsed_ms) : 0ull;
    if (isVaultUnlocked() && (now_s - last_activity_steady_ms_) >= kAutoLockIdleTimeoutMs) {
        lockVaultInternal("Trezor byl automaticky uzamčen po 90 s nečinnosti.",
                          "Vault automatically locked after 90s of inactivity.");
    }
}

void TotpHelperApp::simulateWindowMinimized() {
    if (isVaultUnlocked()) {
        lockVaultInternal("Trezor byl automaticky uzamčen při minimalizaci okna.",
                          "Vault automatically locked when window was minimized.");
    }
}
#endif

void TotpHelperApp::onFrameBegin(const ithaca::view::FrameInfo& /*frame*/) {
    now_ms_ = currentUnixMs();
    const uint64_t steady_ms = steadyNowMs();
    last_frame_steady_ms_ = steady_ms;

    // Minimalizovane / skryte okno (0x0 rozmer okna) nebo 90 sekund bez jakehokoli vstupu uzivatele
    // okamzite uzamkne trezor v RAM (M-45)!
    const ithaca::view::Vec win_sz = services_.windowSize();
    if (win_sz.x <= 0.f || win_sz.y <= 0.f) {
        if (isVaultUnlocked()) {
            lockVaultInternal("Trezor byl automaticky uzamčen při minimalizaci nebo skrytí okna.",
                              "Vault automatically locked when window was minimized or hidden.");
        }
        return;
    }

    if (isVaultUnlocked()) {
        if (steady_ms >= last_activity_steady_ms_ &&
            (steady_ms - last_activity_steady_ms_) >= kAutoLockIdleTimeoutMs) {
            lockVaultInternal("Trezor byl automaticky uzamčen po 90 s nečinnosti.",
                              "Vault automatically locked after 90s of inactivity.");
            return;
        }
        pollAndDecodeCameraFrame();
    } else if (camera_open_) {
        closeCameraScanner();
    }

    const uint64_t cur_seq = shared_state_->mutation_seq.load(std::memory_order_acquire);
    const uint64_t now_sec = now_ms_ / 1000ull;
    if (cur_seq != seen_mutation_seq_) {
        seen_mutation_seq_ = cur_seq;
        refreshVaultFileState();
        refreshLiveCodes(now_sec);
    } else if (isVaultUnlocked() && (now_sec != last_refresh_sec_ || live_codes_.empty())) {
        refreshLiveCodes(now_sec);
    }
}

void TotpHelperApp::onShutdown() {
    lockVaultInternal();
}

void TotpHelperApp::drawHeaderBar(ithaca::view::Ui& ui) {
    ui.brand(tr("APChat TOTP Trezor", "APChat TOTP Vault"));
    ui.sameLine(14.f);
    ui.alignTextToFrame();
    ui.textInk(ithaca::view::Ink::Label,
               tr("Izolovaná 2FA enkláva (bez sítě a bez chatu)",
                  "Isolated 2FA enclave (zero network, zero chat)"));

    const char* theme_labels[8] = {
        lang_ == "en" ? kCalmThemes[0].label_en : kCalmThemes[0].label_cs,
        lang_ == "en" ? kCalmThemes[1].label_en : kCalmThemes[1].label_cs,
        lang_ == "en" ? kCalmThemes[2].label_en : kCalmThemes[2].label_cs,
        lang_ == "en" ? kCalmThemes[3].label_en : kCalmThemes[3].label_cs,
        lang_ == "en" ? kCalmThemes[4].label_en : kCalmThemes[4].label_cs,
        lang_ == "en" ? kCalmThemes[5].label_en : kCalmThemes[5].label_cs,
        lang_ == "en" ? kCalmThemes[6].label_en : kCalmThemes[6].label_cs,
        lang_ == "en" ? kCalmThemes[7].label_en : kCalmThemes[7].label_cs,
    };
    ui.setNextWidth(205.f);
    if (ui.combo("calm_theme", nullptr, theme_index_, theme_labels, 8).changed) {
        recordUserActivity();
        const ithaca::gui::ThemeId chosen = kCalmThemes[theme_index_].id;
        services_.defer([chosen]() { ithaca::gui::setTheme(chosen); });
    }

    ui.sameLine(10.f);
    static constexpr const char* kLangItems[2] = {"CS", "EN"};
    int lang_idx = (lang_ == "en") ? 1 : 0;
    if (ui.segmented("totp_lang_switch", kLangItems, 2, lang_idx).changed) {
        recordUserActivity();
        lang_ = (lang_idx == 1) ? "en" : "cs";
    }

    ui.sameLine(10.f);
    if (ui.checkbox("screen_guard", tr("Ochrana obrazovky", "Screen guard"), screen_capture_protected_).changed) {
        recordUserActivity();
        (void)services_.setScreenCaptureProtected(screen_capture_protected_);
    }

    if (isVaultUnlocked()) {
        ui.sameLine(10.f);
        ithaca::view::ButtonStyle lock_style;
        lock_style.ink = ithaca::view::Ink::Coral;
        if (ui.button("lock_vault", tr("Zamknout trezor", "Lock vault"), lock_style).clicked) {
            lockVaultInternal("Trezor byl bezpečně uzamčen a klíče v RAM byly vynulovány.",
                              "Vault securely locked and RAM keys zeroized.");
        }
    }
    ui.separator();
}

void TotpHelperApp::drawCameraScannerBlock(ithaca::view::Ui& ui, CameraTarget target) {
    const bool active_here = (camera_open_ || synthetic_camera_open_) && camera_target_ == target;
    ithaca::view::ButtonStyle cam_btn;
    cam_btn.primary = !active_here;
    const char* btn_id = (target == CameraTarget::AddAccount) ? "scan_qr_camera_add" : "scan_qr_camera_multi";
    const char* btn_lbl = active_here
                              ? tr("Zavřít kameru", "Close Camera")
                              : tr("Naskenovat QR z kamery", "Scan QR from Camera");
    if (ui.button(btn_id, btn_lbl, cam_btn).clicked) {
        if (active_here) {
            closeCameraScanner();
        } else {
            openCameraScanner(target);
        }
    }

    if (!camera_fallback_msg_.empty() && camera_target_ == target) {
        ui.spacing(6.f);
        ithaca::view::DiagnosticBannerOptions bopts;
        bopts.title = tr("Kamera není dostupná — ruční zadání aktivní",
                         "Camera unavailable — manual entry available");
        (void)ithaca::view::diagnosticBanner(
            ui, "camera_fallback_banner", ithaca::view::DiagnosticKind::Info,
            camera_fallback_msg_.c_str(), bopts);
    }

    if (active_here) {
        ui.spacing(6.f);
        const std::string dev_name = camera_.deviceName();
        const std::string cam_hdr =
            dev_name.empty()
                ? std::string(tr("Živý hledáček kamery (offline ISO/IEC 18004 dekodér)",
                                 "Live camera viewfinder (offline ISO/IEC 18004 decoder)"))
                : (std::string(tr("Kamera: ", "Camera: ")) + dev_name);
        ui.textInk(ithaca::view::Ink::Aqua, cam_hdr.c_str());

        if (camera_tex_.valid()) {
            ui.image(camera_tex_, {320.f, 240.f});
        } else {
            ui.hint(tr("Čekám na první snímek z kamery…", "Waiting for first camera frame…"));
        }

        if (qr_assembler_.totalCount() > 0 && !qr_assembler_.isComplete()) {
            const float frac = static_cast<float>(qr_assembler_.receivedCount()) /
                               static_cast<float>(std::max<size_t>(1, qr_assembler_.totalCount()));
            const std::string prog =
                (lang_ == "en")
                    ? ("Frame " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                       std::to_string(qr_assembler_.totalCount()))
                    : ("Rámec " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                       std::to_string(qr_assembler_.totalCount()));
            ui.progressBar(frac, prog.c_str(), 320.f);
        }
        ui.spacing(6.f);
    }
}

void TotpHelperApp::drawLockedView(ithaca::view::Ui& ui) {
    uint64_t lockout_ms  = 0;
    uint32_t failed_cnt  = 0;
    {
        std::lock_guard<std::mutex> lk(shared_state_->mutex);
        lockout_ms = shared_state_->vault.lockoutUntilMs();
        failed_cnt = shared_state_->vault.failedAttempts();
    }
    const bool in_backoff = lockout_ms > now_ms_;
    if (in_backoff) {
        const uint64_t rem_sec = (lockout_ms - now_ms_ + 999ull) / 1000ull;
        ithaca::view::DiagnosticBannerOptions bopts;
        bopts.title = tr("Ochrana proti hádání PINu (exponenciální odpočet)",
                         "PIN brute-force protection (exponential backoff)");
        const std::string msg =
            (lang_ == "en")
                ? ("Next unlock attempt allowed in " + std::to_string(rem_sec) +
                   " s (failed attempts: " + std::to_string(failed_cnt) + ").")
                : ("Další pokus o odemknutí bude povolen za " + std::to_string(rem_sec) +
                   " s (počet neúspěšných pokusů: " + std::to_string(failed_cnt) + ").");
        (void)ithaca::view::diagnosticBanner(ui, "backoff_banner", ithaca::view::DiagnosticKind::Warning,
                                             msg.c_str(), bopts);
        ui.spacing(8.f);
    }

    if (!vault_exists_) {
        ui.eyebrow(tr("NOVÝ TOTP TREZOR", "NEW TOTP VAULT"));
        ui.textWrapped(tr(
            "Vytvořte samostatný šifrovaný TOTP trezor chráněný číselným PINem (6–32 číslic) a hardwarovým klíčem OS "
            "(Keychain / DPAPI / keyring). Tento proces je 100% oddělený od chatu i sítě.",
            "Create an isolated encrypted TOTP vault protected by a numeric PIN (6–32 digits) and OS hardware secret store "
            "(Keychain / DPAPI / keyring). This process is 100% isolated from chat and network."));
        ui.spacing(8.f);

        ithaca::view::InputTextOptions pin_opts;
        pin_opts.password = true;
        pin_opts.hint     = tr("Zadejte nový PIN (alespoň 6 číslic)", "Enter new PIN (at least 6 digits)");
        ui.setNextWidth(320.f);
        if (ui.inputText("create_pin", pin_input_, pin_opts).changed) recordUserActivity();

        ithaca::view::InputTextOptions confirm_opts;
        confirm_opts.password = true;
        confirm_opts.hint     = tr("Potvrďte nový PIN", "Confirm new PIN");
        ui.setNextWidth(320.f);
        if (ui.inputText("create_pin_confirm", pin_confirm_input_, confirm_opts).changed) recordUserActivity();

        ui.spacing(6.f);
        ithaca::view::ButtonStyle primary_btn;
        primary_btn.primary = true;
        if (ui.button("create_vault_btn", tr("Vytvořit šifrovaný trezor", "Create encrypted vault"), primary_btn).clicked) {
            recordUserActivity();
            if (pin_input_ != pin_confirm_input_) {
                status_message_  = tr("Zadané PINy se neshodují.", "Entered PINs do not match.");
                status_is_error_ = true;
            } else {
                ithaca::Status st;
                {
                    std::lock_guard<std::mutex> lk(shared_state_->mutex);
                    st = shared_state_->vault.createWithPin(pin_input_);
                }
                wipeString(pin_input_);
                wipeString(pin_confirm_input_);
                refreshVaultFileState();
                if (st.ok()) {
                    shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
                    refreshLiveCodes(now_ms_ / 1000ull);
                    status_message_  = tr("TOTP trezor byl vytvořen a odemčen.",
                                          "TOTP vault created and unlocked.");
                    status_is_error_ = false;
                } else {
                    status_message_  = tr("Vytvoření trezoru selhalo (PIN musí mít 6 až 32 číslic).",
                                          "Vault creation failed (PIN must be 6 to 32 digits).");
                    status_is_error_ = true;
                }
            }
        }
        return;
    }

    ui.eyebrow(tr("ODEMKNUTÍ TOTP TREZORU", "UNLOCK TOTP VAULT"));
    ui.hint(vault_path_.c_str());
    ui.spacing(6.f);

    ithaca::view::InputTextOptions pin_opts;
    pin_opts.password        = true;
    pin_opts.commit_on_enter = true;
    pin_opts.hint            = tr("Zadejte PIN trezoru", "Enter vault PIN");
    ui.setNextWidth(320.f);
    const auto pin_resp = ui.inputText("unlock_pin", pin_input_, pin_opts);
    if (pin_resp.changed) recordUserActivity();

    ui.beginDisabled(in_backoff);
    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;
    const bool try_unlock =
        ui.button("unlock_vault_btn", tr("Odemknout PINem", "Unlock with PIN"), primary_btn).clicked ||
        (pin_resp.edited && !in_backoff);
    ui.endDisabled();

    if (try_unlock) {
        recordUserActivity();
        ithaca::Status st;
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            st = shared_state_->vault.unlockWithPinNow(pin_input_);
        }
        wipeString(pin_input_);
        if (st.ok()) {
            shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
            refreshLiveCodes(now_ms_ / 1000ull);
            status_message_  = tr("Trezor byl úspěšně odemčen (auto-lock za 90 s nečinnosti).",
                                  "Vault unlocked (auto-locks after 90s of inactivity).");
            status_is_error_ = false;
        } else {
            status_message_  = tr("Nesprávný PIN nebo aktivní ochranný odpočet.",
                                  "Incorrect PIN or active backoff lockout.");
            status_is_error_ = true;
        }
    }

    ui.spacing(16.f);
    ui.separatorText(tr("Nouzový reset trezoru", "Emergency vault reset"));
    if (!confirm_reset_armed_) {
        if (ui.button("arm_reset_locked", tr("Smazat a resetovat trezor…", "Delete and reset vault…")).clicked) {
            recordUserActivity();
            confirm_reset_armed_ = true;
        }
    } else {
        ui.textInk(ithaca::view::Ink::Error,
                   tr("Opravdu nenávratně přepsat a smazat TOTP trezor?",
                      "Permanently shred and delete the TOTP vault?"));
        ithaca::view::ButtonStyle danger_btn;
        danger_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("confirm_reset_locked", tr("Ano, skartovat trezor", "Yes, shred vault"), danger_btn).clicked) {
            recordUserActivity();
            wipeSensitiveInputs();
            {
                std::lock_guard<std::mutex> lk(shared_state_->mutex);
                (void)shared_state_->vault.resetVault();
            }
            confirm_reset_armed_ = false;
            refreshVaultFileState();
            status_message_  = tr("TOTP trezor byl kryptograficky skartován.",
                                  "TOTP vault cryptographically shredded.");
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("cancel_reset_locked", tr("Zrušit", "Cancel")).clicked) {
            recordUserActivity();
            confirm_reset_armed_ = false;
        }
    }
}

void TotpHelperApp::drawCodesTab(ithaca::view::Ui& ui) {
    if (live_codes_.empty()) {
        ithaca::view::DiagnosticBannerOptions bopts;
        bopts.title = tr("Trezor je zatím prázdný", "Vault is currently empty");
        (void)ithaca::view::diagnosticBanner(
            ui, "empty_vault_info", ithaca::view::DiagnosticKind::Info,
            tr("Přidejte první 2FA účet v záložce „+ Přidat TOTP“ (skenem QR z kamery nebo ručně) či importujte .aptotp / Multi-QR.",
               "Add your first 2FA account in '+ Add TOTP' (camera QR scan or manual entry) or import .aptotp / Multi-QR."),
            bopts);
        return;
    }

    std::optional<apchat::totp::TotpEntryId> to_delete;

    for (size_t i = 0; i < live_codes_.size(); ++i) {
        const auto& row = live_codes_[i];
        ui.pushId(static_cast<int>(i));

        const std::string title = row.issuer.empty() ? row.account : (row.issuer + " — " + row.account);
        ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Body, 1.f, ithaca::view::FontWeight::Bold),
                    title.c_str(), ithaca::view::Ink::Text);

        const std::string spaced = formatSixDigitsSpaced(row.code);
        ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Mono, 1.35f, ithaca::view::FontWeight::Bold),
                    spaced.c_str(), ithaca::view::Ink::Aqua);
        ui.sameLine(18.f);

        ithaca::view::ButtonStyle copy_style;
        copy_style.primary = true;
        if (ui.button("copy_code", tr("Kopírovat (30 s)", "Copy (30 s)"), copy_style).clicked) {
            recordUserActivity();
            services_.setSensitiveClipboardText(row.code, 30000);
            status_message_  = tr("Kód zkopírován do chráněné schránky (automaticky se vymaže za 30 s).",
                                  "Code copied to sensitive clipboard (auto-clears in 30 s).");
            status_is_error_ = false;
        }
        ui.sameLine(8.f);
        ithaca::view::ButtonStyle del_style;
        del_style.ink = ithaca::view::Ink::Coral;
        if (ui.smallButton("delete_entry", tr("Odebrat", "Remove")).clicked) {
            recordUserActivity();
            to_delete = row.id;
        }

        const float frac = static_cast<float>(row.remaining_sec) / static_cast<float>(std::max(1u, row.period));
        const std::string rem_label =
            (lang_ == "en") ? (std::to_string(row.remaining_sec) + " s left")
                            : ("Zbývá " + std::to_string(row.remaining_sec) + " s");
        ui.progressBar(frac, rem_label.c_str(), 260.f);
        ui.hairline();
        ui.popId();
    }

    if (to_delete.has_value()) {
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            ok = shared_state_->vault.removeEntry(*to_delete).ok() && shared_state_->vault.save().ok();
        }
        if (ok) {
            shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
            refreshLiveCodes(now_ms_ / 1000ull);
            status_message_  = tr("Položka byla odebrána z trezoru.", "Entry removed from vault.");
            status_is_error_ = false;
        }
    }
}

void TotpHelperApp::drawAddTab(ithaca::view::Ui& ui) {
    ui.eyebrow(tr("SKENOVÁNÍ QR KÓDU Z KAMERY (OFFLINE)", "SCAN QR CODE FROM CAMERA (OFFLINE)"));
    drawCameraScannerBlock(ui, CameraTarget::AddAccount);

    ui.spacing(8.f);
    ui.separatorText(tr("Ruční zadání tajného klíče Base32", "Manual Base32 Secret Entry"));

    ithaca::view::InputTextOptions iss_opts;
    iss_opts.hint = tr("Služba / Issuer (např. AP Relay Gateway, GitHub)", "Service / Issuer (e.g. AP Relay Gateway, GitHub)");
    ui.setNextWidth(420.f);
    if (ui.inputText("manual_issuer", manual_issuer_input_, iss_opts).changed) recordUserActivity();

    ithaca::view::InputTextOptions acc_opts;
    acc_opts.hint = tr("Účet / E-mail (např. alice@example.test)", "Account / Email (e.g. alice@example.test)");
    ui.setNextWidth(420.f);
    if (ui.inputText("manual_account", manual_account_input_, acc_opts).changed) recordUserActivity();

    ithaca::view::InputTextOptions sec_opts;
    sec_opts.password = true;
    sec_opts.hint     = tr("Tajný klíč Base32 (např. JBSW Y3DP EHPK 3PXP)", "Base32 secret (e.g. JBSW Y3DP EHPK 3PXP)");
    ui.setNextWidth(420.f);
    if (ui.inputText("manual_base32", manual_base32_input_, sec_opts).changed) recordUserActivity();

    ithaca::view::ButtonStyle add_btn;
    add_btn.primary = true;
    if (ui.button("add_manual_btn", tr("Přidat klíč Base32", "Add Base32 Key"), add_btn).clicked) {
        recordUserActivity();
        const std::string iss = trimAscii(manual_issuer_input_);
        const std::string acc = trimAscii(manual_account_input_);
        auto decoded = apchat::totp::decodeBase32Secret(manual_base32_input_);
        wipeString(manual_base32_input_);
        if (iss.empty() || acc.empty() || !decoded.ok() || decoded.value().empty()) {
            status_message_  = tr("Vyplňte službu, účet a platný Base32 klíč.",
                                  "Please fill in service, account, and a valid Base32 secret.");
            status_is_error_ = true;
        } else {
            apchat::totp::TotpEntry entry;
            entry.issuer    = iss;
            entry.account   = acc;
            entry.algorithm = apchat::totp::TotpAlgorithm::Sha1;
            entry.digits    = 6;
            entry.period    = 30;
            entry.secret    = std::move(decoded.value());
            bool ok = false;
            {
                std::lock_guard<std::mutex> lk(shared_state_->mutex);
                auto added = shared_state_->vault.addOrDeduplicateEntry(std::move(entry));
                ok = added.ok() && shared_state_->vault.save().ok();
            }
            if (ok) {
                manual_issuer_input_.clear();
                manual_account_input_.clear();
                shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
                refreshLiveCodes(now_ms_ / 1000ull);
                active_tab_      = 0;
                status_message_  = tr("Účet byl bezpečně uložen do TOTP trezoru.",
                                      "Account securely saved to TOTP vault.");
                status_is_error_ = false;
            } else {
                status_message_  = tr("Uložení položky do trezoru selhalo.", "Failed to save entry to vault.");
                status_is_error_ = true;
            }
        }
    }

    ui.spacing(10.f);
    ui.separatorText(tr("Vložit celé otpauth://totp/ URI", "Paste full otpauth://totp/ URI"));
    ithaca::view::InputTextOptions uri_opts;
    uri_opts.password = true;
    uri_opts.hint     = "otpauth://totp/Issuer:user@example.test?secret=...";
    ui.setNextWidth(520.f);
    if (ui.inputText("otpauth_uri", otpauth_uri_input_, uri_opts).changed) recordUserActivity();

    if (ui.button("add_uri_btn", tr("Přidat otpauth:// do trezoru", "Add otpauth:// to vault"), add_btn).clicked) {
        recordUserActivity();
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            auto imp = shared_state_->vault.importUri(otpauth_uri_input_);
            ok = imp.ok() && shared_state_->vault.save().ok();
        }
        wipeString(otpauth_uri_input_);
        if (ok) {
            shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
            refreshLiveCodes(now_ms_ / 1000ull);
            active_tab_      = 0;
            status_message_  = tr("Účet byl bezpečně uložen do TOTP trezoru.",
                                  "Account securely saved to TOTP vault.");
            status_is_error_ = false;
        } else {
            status_message_  = tr("Neplatné otpauth://totp/ URI.", "Invalid otpauth://totp/ URI.");
            status_is_error_ = true;
        }
    }
}

void TotpHelperApp::drawBackupTab(ithaca::view::Ui& ui) {
    ui.eyebrow(tr("ŠIFROVANÁ ZÁLOHA .APTOTP (ARGON2ID + AES-256-GCM)",
                  "ENCRYPTED .APTOTP BACKUP (ARGON2ID + AES-256-GCM)"));
    ithaca::view::InputTextOptions path_opts;
    path_opts.hint = tr("Cesta k souboru .aptotp", "Path to .aptotp file");
    ui.setNextWidth(480.f);
    if (ui.inputText("aptotp_path", backup_file_path_, path_opts).changed) recordUserActivity();

    ithaca::view::InputTextOptions pass_opts;
    pass_opts.password = true;
    pass_opts.hint     = tr("Heslová fráze (alespoň 12 znaků)", "Passphrase (at least 12 characters)");
    ui.setNextWidth(380.f);
    if (ui.inputText("aptotp_pass", backup_passphrase_, pass_opts).changed) recordUserActivity();
    ui.sameLine();
    if (ui.button("gen_aptotp_pass", tr("Vygenerovat silnou frázi", "Generate strong passphrase")).clicked) {
        recordUserActivity();
        auto gen = apchat::totp::generateExportPassphrase();
        if (gen.ok()) {
            wipeString(backup_passphrase_);
            backup_passphrase_ = std::move(gen.value());
            services_.setSensitiveClipboardText(backup_passphrase_, 30000);
            status_message_  = tr("Vygenerována 120bitová fráze a zkopírována do schránky (30 s).",
                                  "Generated 120-bit passphrase and copied to clipboard (30 s).");
            status_is_error_ = false;
        }
    }

    ui.spacing(6.f);
    ithaca::view::ButtonStyle exp_btn;
    exp_btn.primary = true;
    if (ui.button("export_aptotp_btn", tr("Exportovat .aptotp", "Export .aptotp"), exp_btn).clicked) {
        recordUserActivity();
        ithaca::Result<std::vector<apchat::totp::TotpEntry>> entries =
            ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            entries = shared_state_->vault.exportEntries();
        }
        if (!entries.ok()) {
            wipeString(backup_passphrase_);
            status_message_  = tr("Export selhal: trezor není odemčen.", "Export failed: vault is locked.");
            status_is_error_ = true;
        } else {
            auto blob = apchat::totp::exportAptotp(entries.value(), backup_passphrase_);
            wipeString(backup_passphrase_);
            if (!blob.ok()) {
                status_message_  = tr("Export .aptotp selhal (heslová fráze musí mít alespoň 12 znaků).",
                                      "Export .aptotp failed (passphrase must be at least 12 characters).");
                status_is_error_ = true;
            } else if (!ithaca::io::writePrivateFile(backup_file_path_, blob.value()).ok()) {
                status_message_  = tr("Zápis souboru .aptotp na disk selhal.",
                                      "Failed to write .aptotp file to disk.");
                status_is_error_ = true;
            } else {
                status_message_  = tr("Šifrovaná záloha .aptotp byla uložena s právy pouze pro vlastníka.",
                                      "Encrypted .aptotp backup saved with owner-only permissions.");
                status_is_error_ = false;
            }
        }
    }

    ui.sameLine();
    if (ui.button("import_aptotp_btn", tr("Importovat .aptotp", "Import .aptotp")).clicked) {
        recordUserActivity();
        std::ifstream ifs(ithaca::util::u8path(backup_file_path_), std::ios::binary);
        if (!ifs.is_open()) {
            wipeString(backup_passphrase_);
            status_message_  = tr("Soubor .aptotp nelze otevřít.", "Cannot open .aptotp file.");
            status_is_error_ = true;
        } else {
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)),
                                             std::istreambuf_iterator<char>());
            auto imported = apchat::totp::importAptotp(bytes, backup_passphrase_);
            wipeString(backup_passphrase_);
            if (!imported.ok()) {
                status_message_  = tr("Ověření nebo dešifrování .aptotp selhalo.",
                                      ".aptotp verification or decryption failed.");
                status_is_error_ = true;
            } else {
                ithaca::Result<apchat::totp::TotpImportStats> merged =
                    ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
                bool saved_ok = false;
                {
                    std::lock_guard<std::mutex> lk(shared_state_->mutex);
                    merged = apchat::totp::mergeTotpEntries(shared_state_->vault, imported.value());
                    if (merged.ok()) saved_ok = shared_state_->vault.save().ok();
                }
                if (merged.ok() && saved_ok) {
                    shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
                    refreshLiveCodes(now_ms_ / 1000ull);
                    status_message_ =
                        (lang_ == "en")
                            ? ("Imported entries: " + std::to_string(merged.value().added) +
                               " (duplicates skipped: " + std::to_string(merged.value().skipped_duplicates) + ").")
                            : ("Importováno položek: " + std::to_string(merged.value().added) +
                               " (přeskočeno duplicit: " + std::to_string(merged.value().skipped_duplicates) + ").");
                    status_is_error_ = false;
                } else {
                    status_message_  = tr("Sloučení položek do trezoru selhalo.",
                                          "Failed to merge entries into vault.");
                    status_is_error_ = true;
                }
            }
        }
    }

    ui.spacing(16.f);
    ui.separatorText(tr("Reset odemčeného trezoru", "Reset unlocked vault"));
    if (!confirm_reset_armed_) {
        if (ui.button("arm_reset_unlocked", tr("Resetovat a smazat trezor…", "Reset and delete vault…")).clicked) {
            recordUserActivity();
            confirm_reset_armed_ = true;
        }
    } else {
        ithaca::view::ButtonStyle danger_btn;
        danger_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("confirm_reset_unlocked", tr("Potvrdit skartaci trezoru", "Confirm vault shredding"), danger_btn).clicked) {
            recordUserActivity();
            closeCameraScanner();
            wipeSensitiveInputs();
            {
                std::lock_guard<std::mutex> lk(shared_state_->mutex);
                (void)shared_state_->vault.resetVault();
            }
            confirm_reset_armed_ = false;
            refreshVaultFileState();
            status_message_  = tr("Trezor byl kryptograficky skartován.", "Vault cryptographically shredded.");
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("cancel_reset_unlocked", tr("Zrušit", "Cancel")).clicked) {
            recordUserActivity();
            confirm_reset_armed_ = false;
        }
    }
}

void TotpHelperApp::drawMultiQrTab(ithaca::view::Ui& ui) {
    ui.eyebrow(tr("OFFLINE PŘENOS MULTI-QR (BASE45 + ARGON2ID + 6MÍSTNÝ PIN)",
                  "OFFLINE MULTI-QR TRANSFER (BASE45 + ARGON2ID + 6-DIGIT PIN)"));
    ithaca::view::InputTextOptions pin6_opts;
    pin6_opts.password = true;
    pin6_opts.hint     = tr("6místný přenosový PIN", "6-digit transfer PIN");
    ui.setNextWidth(220.f);
    if (ui.inputText("multi_qr_pin6", qr_pin6_input_, pin6_opts).changed) recordUserActivity();
    ui.sameLine();
    if (ui.button("gen_multi_qr", tr("Vygenerovat Multi-QR", "Generate Multi-QR")).clicked) {
        recordUserActivity();
        ithaca::Result<std::vector<apchat::totp::TotpEntry>> entries =
            ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
        {
            std::lock_guard<std::mutex> lk(shared_state_->mutex);
            entries = shared_state_->vault.exportEntries();
        }
        if (!entries.ok() || entries.value().empty()) {
            wipeString(qr_pin6_input_);
            status_message_  = tr("Pro Multi-QR export musí trezor obsahovat alespoň jednu položku.",
                                  "Vault must contain at least one entry for Multi-QR export.");
            status_is_error_ = true;
        } else {
            auto exp = apchat::totp::exportMultiQr(entries.value(), qr_pin6_input_);
            wipeString(qr_pin6_input_);
            if (!exp.ok()) {
                status_message_  = tr("Multi-QR export selhal (zadejte přesně 6 číslic PINu).",
                                      "Multi-QR export failed (enter exactly 6 PIN digits).");
                status_is_error_ = true;
            } else {
                qr_export_transfer_hex_ = bytesToHex(exp.value().transfer_id);
                qr_export_key_hex_      = bytesToHex(exp.value().qr_key.view());
                qr_export_frames_       = std::move(exp.value().qr_frames);
                qr_export_index_        = 0;
                status_message_         = tr("Multi-QR rámce připraveny k naskenování.",
                                             "Multi-QR frames ready for scanning.");
                status_is_error_        = false;
            }
        }
    }

    if (!qr_export_frames_.empty()) {
        ui.spacing(6.f);
        if (qr_export_index_ < 0 || qr_export_index_ >= static_cast<int>(qr_export_frames_.size())) {
            qr_export_index_ = 0;
        }
        const std::string hdr =
            (lang_ == "en")
                ? ("QR frame " + std::to_string(qr_export_index_ + 1) + " / " +
                   std::to_string(qr_export_frames_.size()) + " (transfer ID: " + qr_export_transfer_hex_ + ")")
                : ("QR rámec " + std::to_string(qr_export_index_ + 1) + " / " +
                   std::to_string(qr_export_frames_.size()) + " (ID přenosu: " + qr_export_transfer_hex_ + ")");
        ui.text(hdr.c_str());
        (void)ithaca::view::qrCodeWidget(ui, "multi_qr_canvas",
                                         qr_export_frames_[static_cast<size_t>(qr_export_index_)], 210.f);
        if (qr_export_frames_.size() > 1) {
            if (ui.pager("multi_qr_pager", qr_export_index_, static_cast<int>(qr_export_frames_.size())).changed) {
                recordUserActivity();
            }
        }
        if (ui.button("copy_qr_key", tr("Zkopírovat klíč přenosu K_qr (30 s)", "Copy transfer key K_qr (30 s)")).clicked) {
            recordUserActivity();
            services_.setSensitiveClipboardText(qr_export_key_hex_, 30000);
            status_message_  = tr("Klíč K_qr zkopírován do chráněné schránky (30 s).",
                                  "Key K_qr copied to sensitive clipboard (30 s).");
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("clear_multi_qr", tr("Zavřít QR přenos", "Close QR transfer")).clicked) {
            recordUserActivity();
            wipeString(qr_export_key_hex_);
            for (auto& f : qr_export_frames_) wipeString(f);
            qr_export_frames_.clear();
        }
    }

    ui.spacing(12.f);
    ui.separatorText(tr("Import Multi-QR rámců (kamera nebo Base45)", "Import Multi-QR Frames (Camera or Base45)"));
    drawCameraScannerBlock(ui, CameraTarget::MultiQr);

    if (qr_assembler_.totalCount() > 0) {
        const std::string prog_line =
            (lang_ == "en")
                ? ("Frame " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                   std::to_string(qr_assembler_.totalCount()))
                : ("Rámec " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                   std::to_string(qr_assembler_.totalCount()));
        ui.textInk(ithaca::view::Ink::Aqua, prog_line.c_str());
    }

    ithaca::view::InputTextOptions frame_opts;
    frame_opts.hint = tr("Base45 rámec AQ1...", "Base45 frame AQ1...");
    ui.setNextWidth(420.f);
    if (ui.inputText("qr_import_frame", qr_import_frame_input_, frame_opts).changed) recordUserActivity();
    ui.sameLine();
    if (ui.button("feed_qr_frame", tr("Přidat rámec", "Add frame")).clicked) {
        recordUserActivity();
        const ithaca::Status st = qr_assembler_.addFrame(qr_import_frame_input_);
        wipeString(qr_import_frame_input_);
        if (st.ok()) {
            status_message_ =
                (lang_ == "en")
                    ? ("Frame " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                       std::to_string(qr_assembler_.totalCount()) + " accepted.")
                    : ("Rámec " + std::to_string(qr_assembler_.receivedCount()) + " / " +
                       std::to_string(qr_assembler_.totalCount()) + " přijat.");
            status_is_error_ = false;
        } else {
            status_message_  = tr("Neplatný nebo nekompatibilní Multi-QR rámec.",
                                  "Invalid or incompatible Multi-QR frame.");
            status_is_error_ = true;
        }
    }

    if (qr_assembler_.isComplete()) {
        ithaca::view::InputTextOptions key_opts;
        key_opts.password = true;
        key_opts.hint     = tr("64-hex klíč K_qr", "64-hex key K_qr");
        ui.setNextWidth(340.f);
        if (ui.inputText("qr_import_key", qr_import_key_hex_, key_opts).changed) recordUserActivity();

        ithaca::view::InputTextOptions ipin_opts;
        ipin_opts.password = true;
        ipin_opts.hint     = tr("6místný PIN", "6-digit PIN");
        ui.setNextWidth(160.f);
        if (ui.inputText("qr_import_pin6", qr_import_pin6_, ipin_opts).changed) recordUserActivity();
        ui.sameLine();
        if (ui.button("finalize_qr_import", tr("Dokončit import Multi-QR", "Complete Multi-QR import")).clicked) {
            recordUserActivity();
            std::array<uint8_t, 32> raw_key{};
            if (!parseHexFixed(qr_import_key_hex_, raw_key.data(), raw_key.size())) {
                status_message_  = tr("Klíč K_qr musí obsahovat přesně 64 hex znaků.",
                                      "Key K_qr must be exactly 64 hex characters.");
                status_is_error_ = true;
            } else {
                apchat::totp::MultiQrImportOptions iopts;
#if defined(APCHAT_BUILDING_GUI_TESTS)
                iopts.allow_fast_kdf_for_tests = true;
#endif
                auto dec = qr_assembler_.finalize(raw_key, qr_import_pin6_, iopts);
                ithaca::crypto::secureZero(raw_key.data(), raw_key.size());
                wipeString(qr_import_key_hex_);
                wipeString(qr_import_pin6_);
                if (!dec.ok()) {
                    status_message_  = tr("Ověření AEAD u Multi-QR přenosu selhalo.",
                                          "Multi-QR AEAD verification failed.");
                    status_is_error_ = true;
                } else {
                    ithaca::Result<apchat::totp::TotpImportStats> merged =
                        ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "locked");
                    bool saved_ok = false;
                    {
                        std::lock_guard<std::mutex> lk(shared_state_->mutex);
                        merged = apchat::totp::mergeTotpEntries(shared_state_->vault, dec.value());
                        if (merged.ok()) saved_ok = shared_state_->vault.save().ok();
                    }
                    qr_assembler_ = apchat::totp::MultiQrAssembler{};
                    if (merged.ok() && saved_ok) {
                        shared_state_->mutation_seq.fetch_add(1, std::memory_order_acq_rel);
                        refreshLiveCodes(now_ms_ / 1000ull);
                        active_tab_     = 0;
                        status_message_ =
                            (lang_ == "en")
                                ? ("Multi-QR import complete (" + std::to_string(merged.value().added) + " accounts).")
                                : ("Multi-QR import dokončen (" + std::to_string(merged.value().added) + " účtů).");
                        status_is_error_ = false;
                    }
                }
            }
        }
    }
}

void TotpHelperApp::drawUnlockedView(ithaca::view::Ui& ui) {
    const char* tabs[4] = {
        tr("Živé kódy", "Live Codes"),
        tr("+ Přidat TOTP", "+ Add TOTP"),
        tr("Záloha .aptotp", "Backup .aptotp"),
        tr("Import / Export Multi-QR", "Import / Export Multi-QR"),
    };
    if (ui.tabBar("totp_tabs", tabs, 4, active_tab_).changed) {
        recordUserActivity();
        if (camera_open_ || synthetic_camera_open_) {
            closeCameraScanner();
        }
    }
    ui.spacing(8.f);

    const ithaca::view::Vec avail = ui.available();
    const ithaca::view::Box body_box{ui.cursorPos().x, ui.cursorPos().y,
                                     std::max(100.f, avail.x), std::max(120.f, avail.y - 34.f)};
    if (ui.beginScroll("totp_body", body_box)) {
        switch (active_tab_) {
            case 0: drawCodesTab(ui); break;
            case 1: drawAddTab(ui); break;
            case 2: drawBackupTab(ui); break;
            case 3: drawMultiQrTab(ui); break;
            default: drawCodesTab(ui); break;
        }
        ui.endScroll();
    }
}

void TotpHelperApp::draw(ithaca::view::Ui& ui) {
    const ithaca::view::Vec mp = ui.input().mouse_pos;
    if (!has_last_mouse_pos_) {
        last_mouse_pos_     = mp;
        has_last_mouse_pos_ = true;
    } else if (mp.x != last_mouse_pos_.x || mp.y != last_mouse_pos_.y) {
        last_mouse_pos_ = mp;
        recordUserActivity();
    }

    const ithaca::view::Box full = ui.area();
    ithaca::view::PanelStyle root_style;
    root_style.background = true;
    root_style.padding    = 16.f;
    if (ui.beginPanel("totp_root", full, root_style)) {
        drawHeaderBar(ui);
        ui.spacing(6.f);
        if (!isVaultUnlocked()) {
            drawLockedView(ui);
        } else {
            drawUnlockedView(ui);
        }

        if (!status_message_.empty()) {
            ui.statusBar(status_message_.c_str(),
                         status_is_error_ ? ithaca::view::StatusKind::Error : ithaca::view::StatusKind::Ok);
        } else {
            ui.statusBar(isVaultUnlocked()
                             ? tr("TOTP enkláva odemčena — auto-lock 90 s · ochrana schránky 30 s",
                                  "TOTP enclave unlocked — 90s auto-lock · 30s sensitive clipboard")
                             : tr("TOTP enkláva uzamčena", "TOTP enclave locked"),
                         ithaca::view::StatusKind::Info);
        }
        ui.endPanel();
    }
}

}  // namespace apchat::totp_helper
