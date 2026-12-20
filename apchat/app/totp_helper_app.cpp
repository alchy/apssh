// @component apchat-totp-helper
// @purpose   Implementace izolovaneho TOTP trezoru apchat-totp-helper (okno nad ithaca::gui/view + --ipc-stdio bez tajemstvi).
// @depends   core, crypto, io, util, view, gui
// @thread    gui
#include "totp_helper_app.h"

#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/utf8_path.h>
#include <ithaca/view/qr_code.h>
#include <ithaca/view/widgets_ext.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>

namespace apchat::totp_helper {

namespace {

using Json = nlohmann::json;

uint64_t currentUnixMs() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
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

bool hasForbiddenSecretKey(const Json& obj) {
    static constexpr std::string_view kForbiddenKeys[] = {
        "pin", "old_pin", "new_pin", "pin6", "passphrase",
        "otpauth", "otpauth_uri", "uri", "secret", "seed",
        "qr_key", "qr_key_hex", "now_sec", "now_ms",
    };
    for (const auto& [k, _] : obj.items()) {
        for (std::string_view bad : kForbiddenKeys) {
            if (k == bad) return true;
        }
    }
    return false;
}

}  // namespace

std::string defaultTotpVaultPath() {
    const char* env_dir = std::getenv(ithaca::util::kConfigDirEnv);  // NOLINT(concurrency-mt-unsafe)
    std::string base    = (env_dir != nullptr && env_dir[0] != '\0')
                              ? std::string(env_dir)
                              : ithaca::util::defaultConfigDirCandidates(ithaca::util::ConfigDirScope::Local).primary;
    if (base.empty()) return "apchat.totp.vault";
    const auto dir = ithaca::util::u8path(base) / "apchat-totp";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return ithaca::util::u8str(dir / "apchat.totp.vault");
}

std::string handleTotpIpcLine(apchat::totp::TotpVault& vault,
                              const std::string&       vault_path,
                              std::string_view         json_line) {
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

    // Prisny zakaz jakychkoli tajemstvi (PIN, otpauth://, seed) i podvrzeni casu (now_sec/now_ms) pres IPC!
    if (hasForbiddenSecretKey(req)) {
        for (auto& [_, val] : req.items()) {
            if (val.is_string()) {
                auto& s = val.get_ref<std::string&>();
                if (!s.empty()) ithaca::crypto::secureZero(s.data(), s.size());
            }
        }
        resp["ok"]    = false;
        resp["error"] = "forbidden_field";
        return resp.dump();
    }

    const auto cmd_it = req.find("cmd");
    if (cmd_it == req.end() || !cmd_it->is_string()) {
        resp["ok"]    = false;
        resp["error"] = "missing_cmd";
        return resp.dump();
    }
    const std::string cmd = cmd_it->get<std::string>();

    if (cmd == "status") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id") {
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
        resp["exists"]               = exists;
        resp["unlocked"]             = unlocked;
        resp["entry_count"]          = entry_count;
        resp["failed_attempts"]      = vault.failedAttempts();
        resp["backoff_remaining_ms"] = rem_ms;
        return resp.dump();
    }

    if (cmd == "lock") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id") {
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        vault.lock();
        resp["ok"]       = true;
        resp["unlocked"] = false;
        return resp.dump();
    }

    if (cmd == "verify_code") {
        for (const auto& [k, _] : req.items()) {
            if (k != "cmd" && k != "id" && k != "code" && k != "entry_id") {
                resp["ok"]    = false;
                resp["error"] = "unexpected_field";
                return resp.dump();
            }
        }
        auto code_it = req.find("code");
        if (code_it == req.end() || !code_it->is_string()) {
            resp["ok"]    = false;
            resp["error"] = "invalid_code";
            return resp.dump();
        }

        std::string code = code_it->get<std::string>();
        auto& raw_json_code = code_it->get_ref<std::string&>();
        if (!raw_json_code.empty()) {
            ithaca::crypto::secureZero(raw_json_code.data(), raw_json_code.size());
        }

        std::string entry_id_hex;
        if (auto eid_it = req.find("entry_id"); eid_it != req.end()) {
            if (!eid_it->is_string()) {
                wipeString(code);
                resp["ok"]    = false;
                resp["error"] = "invalid_entry_id";
                return resp.dump();
            }
            entry_id_hex = eid_it->get<std::string>();
        }

        if (!vault.isUnlocked()) {
            wipeString(code);
            resp["ok"]    = false;
            resp["error"] = "vault_locked";
            return resp.dump();
        }

        apchat::totp::TotpEntryId parsed_id{};
        const apchat::totp::TotpEntryId* id_ptr = nullptr;
        if (!entry_id_hex.empty()) {
            if (!parseHexFixed(entry_id_hex, parsed_id.data(), parsed_id.size())) {
                wipeString(code);
                resp["ok"]    = false;
                resp["error"] = "invalid_entry_id";
                return resp.dump();
            }
            id_ptr = &parsed_id;
        }

        // Vzdy pouziva system_clock uvnitr TOTP enklavy (nikdy now_sec z IPC!).
        auto matched = vault.verifyCurrentCode(id_ptr, code);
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

    resp["ok"]    = false;
    resp["error"] = "forbidden_command";
    return resp.dump();
}

int runTotpIpcStdioLoop(const std::string& vault_path,
                        apchat::totp::VaultOptions vault_options) {
    apchat::totp::TotpVault vault(vault_path, vault_options);
    std::string line;
    while (std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty()) continue;
        const std::string response = handleTotpIpcLine(vault, vault_path, line);
        ithaca::crypto::secureZero(line.data(), line.size());
        line.clear();
        std::cout << response << '\n' << std::flush;
    }
    vault.lock();
    return 0;
}

// ---- TotpHelperApp (GUI rezim nad ithaca::gui + ithaca::view) ------------------------------------

TotpHelperApp::TotpHelperApp(ithaca::gui::AppServices& services, TotpHelperConfig config)
    : services_(services),
      vault_path_(config.vault_path.empty() ? defaultTotpVaultPath() : std::move(config.vault_path)),
      vault_(vault_path_, config.vault_options),
      theme_index_(findCalmThemeIndex(config.initial_theme)) {
    std::error_code ec;
    const auto parent = ithaca::util::u8path(vault_path_).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    backup_file_path_ = vault_path_ + ".aptotp";

    // Ochranu proti snimani obrazovky zapneme ihned pri startu okna.
    (void)services_.setScreenCaptureProtected(true);
    screen_capture_protected_ = true;

    refreshVaultFileState();
}

TotpHelperApp::~TotpHelperApp() {
    wipeSensitiveInputs();
    vault_.lock();
}

void TotpHelperApp::wipeSensitiveInputs() noexcept {
    wipeString(pin_input_);
    wipeString(pin_confirm_input_);
    wipeString(otpauth_uri_input_);
    wipeString(backup_passphrase_);
    wipeString(qr_pin6_input_);
    wipeString(qr_export_key_hex_);
    wipeString(qr_import_frame_input_);
    wipeString(qr_import_key_hex_);
    wipeString(qr_import_pin6_);
    for (auto& frame : qr_export_frames_) wipeString(frame);
    qr_export_frames_.clear();
    for (auto& row : live_codes_) wipeString(row.code);
    live_codes_.clear();
}

void TotpHelperApp::refreshVaultFileState() {
    std::error_code ec;
    vault_exists_ = std::filesystem::is_regular_file(ithaca::util::u8path(vault_path_), ec);
}

void TotpHelperApp::refreshLiveCodes(uint64_t now_sec) {
    if (!vault_.isUnlocked()) {
        for (auto& row : live_codes_) wipeString(row.code);
        live_codes_.clear();
        return;
    }
    auto entries = vault_.listEntries();
    if (!entries.ok()) return;

    std::vector<LiveCodeRow> updated;
    updated.reserve(entries.value().size());
    for (const auto& info : entries.value()) {
        auto code_res = vault_.generateCode(info.id, now_sec);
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
    for (auto& old_row : live_codes_) wipeString(old_row.code);
    live_codes_       = std::move(updated);
    last_refresh_sec_ = now_sec;
}

ithaca::Status TotpHelperApp::createVaultWithPinForTest(std::string_view pin) {
    const ithaca::Status st = vault_.createWithPin(pin);
    refreshVaultFileState();
    if (st.ok()) refreshLiveCodes(currentUnixMs() / 1000ull);
    return st;
}

ithaca::Status TotpHelperApp::unlockVaultWithPinForTest(std::string_view pin) {
    const ithaca::Status st = vault_.unlockWithPinNow(pin);
    if (st.ok()) refreshLiveCodes(currentUnixMs() / 1000ull);
    return st;
}

ithaca::Status TotpHelperApp::addOtpAuthUriForTest(std::string_view uri) {
    auto parsed = apchat::totp::parseOtpAuthUri(uri);
    if (!parsed.ok()) return parsed.error();
    if (const ithaca::Status st = vault_.addEntry(std::move(parsed.value())); !st.ok()) return st;
    if (const ithaca::Status st = vault_.save(); !st.ok()) return st;
    refreshLiveCodes(currentUnixMs() / 1000ull);
    return ithaca::okStatus();
}

ithaca::Status TotpHelperApp::startMultiQrExportForTest(std::string_view pin6) {
    auto entries = vault_.exportEntries();
    if (!entries.ok()) return entries.error();
    auto exp = apchat::totp::exportMultiQr(entries.value(), pin6);
    if (!exp.ok()) return exp.error();
    qr_export_transfer_hex_ = bytesToHex(exp.value().transfer_id);
    qr_export_key_hex_      = bytesToHex(exp.value().qr_key.view());
    qr_export_frames_       = std::move(exp.value().qr_frames);
    qr_export_index_        = 0;
    active_tab_             = 3;
    return ithaca::okStatus();
}

void TotpHelperApp::onFrameBegin(const ithaca::view::FrameInfo& /*frame*/) {
    now_ms_ = currentUnixMs();
    const uint64_t now_sec = now_ms_ / 1000ull;
    if (vault_.isUnlocked() && (now_sec != last_refresh_sec_ || live_codes_.empty())) {
        refreshLiveCodes(now_sec);
    }
}

void TotpHelperApp::onShutdown() {
    wipeSensitiveInputs();
    vault_.lock();
}

void TotpHelperApp::drawHeaderBar(ithaca::view::Ui& ui) {
    ui.brand("APChat TOTP Trezor");
    ui.sameLine(14.f);
    ui.alignTextToFrame();
    ui.textInk(ithaca::view::Ink::Label, "Izolovaná 2FA enkláva (bez sítě a bez chatu)");

    const char* theme_labels[8] = {
        kCalmThemes[0].label, kCalmThemes[1].label, kCalmThemes[2].label, kCalmThemes[3].label,
        kCalmThemes[4].label, kCalmThemes[5].label, kCalmThemes[6].label, kCalmThemes[7].label,
    };
    ui.setNextWidth(210.f);
    if (ui.combo("calm_theme", nullptr, theme_index_, theme_labels, 8).changed) {
        const ithaca::gui::ThemeId chosen = kCalmThemes[theme_index_].id;
        services_.defer([chosen]() { ithaca::gui::setTheme(chosen); });
    }

    ui.sameLine(12.f);
    if (ui.checkbox("screen_guard", "Ochrana obrazovky", screen_capture_protected_).changed) {
        (void)services_.setScreenCaptureProtected(screen_capture_protected_);
    }

    if (vault_.isUnlocked()) {
        ui.sameLine(12.f);
        ithaca::view::ButtonStyle lock_style;
        lock_style.ink = ithaca::view::Ink::Coral;
        if (ui.button("lock_vault", "Zamknout trezor", lock_style).clicked) {
            wipeSensitiveInputs();
            vault_.lock();
            status_message_  = "Trezor byl bezpečně uzamčen a klíče v RAM byly vynulovány.";
            status_is_error_ = false;
        }
    }
    ui.separator();
}

void TotpHelperApp::drawLockedView(ithaca::view::Ui& ui) {
    const uint64_t lockout_ms = vault_.lockoutUntilMs();
    const bool in_backoff     = lockout_ms > now_ms_;
    if (in_backoff) {
        const uint64_t rem_sec = (lockout_ms - now_ms_ + 999ull) / 1000ull;
        ithaca::view::DiagnosticBannerOptions bopts;
        bopts.title = "Ochrana proti hádání PINu (exponenciální odpočet)";
        const std::string msg = "Další pokus o odemknutí bude povolen za " + std::to_string(rem_sec) +
                                " s (počet neúspěšných pokusů: " + std::to_string(vault_.failedAttempts()) + ").";
        (void)ithaca::view::diagnosticBanner(ui, "backoff_banner", ithaca::view::DiagnosticKind::Warning,
                                             msg.c_str(), bopts);
        ui.spacing(8.f);
    }

    if (!vault_exists_) {
        ui.eyebrow("NOVÝ TOTP TREZOR");
        ui.textWrapped("Vytvořte samostatný šifrovaný TOTP trezor chráněný číselným PINem (nejméně 6 číslic). "
                       "Tento proces je fyzicky oddělený od chatu i sítě.");
        ui.spacing(8.f);

        ithaca::view::InputTextOptions pin_opts;
        pin_opts.password = true;
        pin_opts.hint     = "Zadejte nový PIN (alespoň 6 číslic)";
        ui.setNextWidth(320.f);
        (void)ui.inputText("create_pin", pin_input_, pin_opts);

        ithaca::view::InputTextOptions confirm_opts;
        confirm_opts.password = true;
        confirm_opts.hint     = "Potvrďte nový PIN";
        ui.setNextWidth(320.f);
        (void)ui.inputText("create_pin_confirm", pin_confirm_input_, confirm_opts);

        ui.spacing(6.f);
        ithaca::view::ButtonStyle primary_btn;
        primary_btn.primary = true;
        if (ui.button("create_vault_btn", "Vytvořit šifrovaný trezor", primary_btn).clicked) {
            if (pin_input_ != pin_confirm_input_) {
                status_message_  = "Zadané PINy se neshodují.";
                status_is_error_ = true;
            } else {
                const ithaca::Status st = vault_.createWithPin(pin_input_);
                wipeString(pin_input_);
                wipeString(pin_confirm_input_);
                refreshVaultFileState();
                if (st.ok()) {
                    refreshLiveCodes(now_ms_ / 1000ull);
                    status_message_  = "TOTP trezor byl vytvořen a odemčen.";
                    status_is_error_ = false;
                } else {
                    status_message_  = "Vytvoření trezoru selhalo (PIN musí mít 6 až 32 číslic).";
                    status_is_error_ = true;
                }
            }
        }
        return;
    }

    ui.eyebrow("ODEMKNUTÍ TOTP TREZORU");
    ui.hint(vault_path_.c_str());
    ui.spacing(6.f);

    ithaca::view::InputTextOptions pin_opts;
    pin_opts.password        = true;
    pin_opts.commit_on_enter = true;
    pin_opts.hint            = "Zadejte PIN trezoru";
    ui.setNextWidth(320.f);
    const auto pin_resp = ui.inputText("unlock_pin", pin_input_, pin_opts);

    ui.beginDisabled(in_backoff);
    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;
    const bool try_unlock = ui.button("unlock_vault_btn", "Odemknout PINem", primary_btn).clicked ||
                            (pin_resp.edited && !in_backoff);
    ui.endDisabled();

    if (try_unlock) {
        const ithaca::Status st = vault_.unlockWithPinNow(pin_input_);
        wipeString(pin_input_);
        if (st.ok()) {
            refreshLiveCodes(now_ms_ / 1000ull);
            status_message_  = "Trezor byl úspěšně odemčen.";
            status_is_error_ = false;
        } else {
            status_message_  = "Nesprávný PIN nebo aktivní ochranný odpočet.";
            status_is_error_ = true;
        }
    }

    ui.spacing(16.f);
    ui.separatorText("Nouzový reset trezoru");
    if (!confirm_reset_armed_) {
        if (ui.button("arm_reset_locked", "Smazat a resetovat trezor…").clicked) {
            confirm_reset_armed_ = true;
        }
    } else {
        ui.textInk(ithaca::view::Ink::Error, "Opravdu nenávratně přepsat a smazat TOTP trezor?");
        ithaca::view::ButtonStyle danger_btn;
        danger_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("confirm_reset_locked", "Ano, skartovat trezor", danger_btn).clicked) {
            wipeSensitiveInputs();
            (void)vault_.resetVault();
            confirm_reset_armed_ = false;
            refreshVaultFileState();
            status_message_  = "TOTP trezor byl kryptograficky skartován.";
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("cancel_reset_locked", "Zrušit").clicked) {
            confirm_reset_armed_ = false;
        }
    }
}

void TotpHelperApp::drawCodesTab(ithaca::view::Ui& ui) {
    if (live_codes_.empty()) {
        ithaca::view::DiagnosticBannerOptions bopts;
        bopts.title = "Trezor je zatím prázdný";
        (void)ithaca::view::diagnosticBanner(
            ui, "empty_vault_info", ithaca::view::DiagnosticKind::Info,
            "Přidejte první 2FA účet v záložce „Přidat účet“ nebo importujte zálohu .aptotp / Multi-QR.",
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
        if (ui.button("copy_code", "Kopírovat (30 s)", copy_style).clicked) {
            services_.setSensitiveClipboardText(row.code, 30000);
            status_message_  = "Kód zkopírován do chráněné schránky (vymaže se za 30 s).";
            status_is_error_ = false;
        }
        ui.sameLine(8.f);
        ithaca::view::ButtonStyle del_style;
        del_style.ink = ithaca::view::Ink::Coral;
        if (ui.smallButton("delete_entry", "Odebrat").clicked) {
            to_delete = row.id;
        }

        const float frac = static_cast<float>(row.remaining_sec) / static_cast<float>(std::max(1u, row.period));
        const std::string rem_label = "Zbývá " + std::to_string(row.remaining_sec) + " s";
        ui.progressBar(frac, rem_label.c_str(), 260.f);
        ui.hairline();
        ui.popId();
    }

    if (to_delete.has_value()) {
        if (vault_.removeEntry(*to_delete).ok() && vault_.save().ok()) {
            refreshLiveCodes(now_ms_ / 1000ull);
            status_message_  = "Položka byla odebrána z trezoru.";
            status_is_error_ = false;
        }
    }
}

void TotpHelperApp::drawAddTab(ithaca::view::Ui& ui) {
    ui.eyebrow("PŘIDÁNÍ OTP ÚČTU (OTPAUTH://)");
    ui.textWrapped("Vložte standardní URI ve tvaru otpauth://totp/Issuer:ucet@example.test?secret=...&issuer=Issuer. "
                   "Vstupní řetězec se po uložení okamžitě vynuluje v paměti.");
    ui.spacing(6.f);

    ithaca::view::InputTextOptions uri_opts;
    uri_opts.password = true;
    uri_opts.hint     = "otpauth://totp/...";
    ui.setNextWidth(520.f);
    (void)ui.inputText("otpauth_uri", otpauth_uri_input_, uri_opts);

    ithaca::view::ButtonStyle add_btn;
    add_btn.primary = true;
    if (ui.button("add_uri_btn", "Přidat do trezoru", add_btn).clicked) {
        auto parsed = apchat::totp::parseOtpAuthUri(otpauth_uri_input_);
        wipeString(otpauth_uri_input_);
        if (!parsed.ok()) {
            status_message_  = "Neplatné otpauth://totp/ URI.";
            status_is_error_ = true;
        } else {
            const ithaca::Status st = vault_.addEntry(std::move(parsed.value()));
            if (st.ok() && vault_.save().ok()) {
                refreshLiveCodes(now_ms_ / 1000ull);
                active_tab_      = 0;
                status_message_  = "Účet byl bezpečně uložen do TOTP trezoru.";
                status_is_error_ = false;
            } else {
                status_message_  = "Uložení položky do trezoru selhalo.";
                status_is_error_ = true;
            }
        }
    }
}

void TotpHelperApp::drawBackupTab(ithaca::view::Ui& ui) {
    ui.eyebrow("ŠIFROVANÁ ZÁLOHA .APTOTP (ARGON2ID + AES-256-GCM)");
    ithaca::view::InputTextOptions path_opts;
    path_opts.hint = "Cesta k souboru .aptotp";
    ui.setNextWidth(480.f);
    (void)ui.inputText("aptotp_path", backup_file_path_, path_opts);

    ithaca::view::InputTextOptions pass_opts;
    pass_opts.password = true;
    pass_opts.hint     = "Heslová fráze (alespoň 12 znaků)";
    ui.setNextWidth(380.f);
    (void)ui.inputText("aptotp_pass", backup_passphrase_, pass_opts);
    ui.sameLine();
    if (ui.button("gen_aptotp_pass", "Vygenerovat silnou frázi").clicked) {
        auto gen = apchat::totp::generateExportPassphrase();
        if (gen.ok()) {
            wipeString(backup_passphrase_);
            backup_passphrase_ = std::move(gen.value());
            services_.setSensitiveClipboardText(backup_passphrase_, 30000);
            status_message_  = "Vygenerována 120bitová fráze a zkopírována do schránky (30 s).";
            status_is_error_ = false;
        }
    }

    ui.spacing(6.f);
    ithaca::view::ButtonStyle exp_btn;
    exp_btn.primary = true;
    if (ui.button("export_aptotp_btn", "Exportovat .aptotp", exp_btn).clicked) {
        auto entries = vault_.exportEntries();
        if (!entries.ok()) {
            status_message_  = "Export selhal: trezor není odemčen.";
            status_is_error_ = true;
        } else {
            auto blob = apchat::totp::exportAptotp(entries.value(), backup_passphrase_);
            wipeString(backup_passphrase_);
            if (!blob.ok()) {
                status_message_  = "Export .aptotp selhal (heslová fráze musí mít alespoň 12 znaků).";
                status_is_error_ = true;
            } else if (!ithaca::io::writePrivateFile(backup_file_path_, blob.value()).ok()) {
                status_message_  = "Zápis souboru .aptotp na disk selhal.";
                status_is_error_ = true;
            } else {
                status_message_  = "Šifrovaná záloha .aptotp byla uložena s právy pouze pro vlastníka.";
                status_is_error_ = false;
            }
        }
    }

    ui.sameLine();
    if (ui.button("import_aptotp_btn", "Importovat .aptotp").clicked) {
        std::ifstream ifs(ithaca::util::u8path(backup_file_path_), std::ios::binary);
        if (!ifs.is_open()) {
            wipeString(backup_passphrase_);
            status_message_  = "Soubor .aptotp nelze otevřít.";
            status_is_error_ = true;
        } else {
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)),
                                             std::istreambuf_iterator<char>());
            auto imported = apchat::totp::importAptotp(bytes, backup_passphrase_);
            wipeString(backup_passphrase_);
            if (!imported.ok()) {
                status_message_  = "Ověření nebo dešifrování .aptotp selhalo.";
                status_is_error_ = true;
            } else {
                auto merged = apchat::totp::mergeTotpEntries(vault_, imported.value());
                if (merged.ok() && vault_.save().ok()) {
                    refreshLiveCodes(now_ms_ / 1000ull);
                    status_message_ = "Importováno položek: " + std::to_string(merged.value().added) +
                                      " (přeskočeno duplicit: " + std::to_string(merged.value().skipped_duplicates) + ").";
                    status_is_error_ = false;
                } else {
                    status_message_  = "Sloučení položek do trezoru selhalo.";
                    status_is_error_ = true;
                }
            }
        }
    }

    ui.spacing(16.f);
    ui.separatorText("Reset odemčeného trezoru");
    if (!confirm_reset_armed_) {
        if (ui.button("arm_reset_unlocked", "Resetovat a smazat trezor…").clicked) {
            confirm_reset_armed_ = true;
        }
    } else {
        ithaca::view::ButtonStyle danger_btn;
        danger_btn.ink = ithaca::view::Ink::Coral;
        if (ui.button("confirm_reset_unlocked", "Potvrdit skartaci trezoru", danger_btn).clicked) {
            wipeSensitiveInputs();
            (void)vault_.resetVault();
            confirm_reset_armed_ = false;
            refreshVaultFileState();
            status_message_  = "Trezor byl kryptograficky skartován.";
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("cancel_reset_unlocked", "Zrušit").clicked) {
            confirm_reset_armed_ = false;
        }
    }
}

void TotpHelperApp::drawMultiQrTab(ithaca::view::Ui& ui) {
    ui.eyebrow("OFFLINE PŘENOS MULTI-QR (BASE45 + HKDF + 6MÍSTNÝ PIN)");
    ithaca::view::InputTextOptions pin6_opts;
    pin6_opts.password = true;
    pin6_opts.hint     = "6místný přenosový PIN";
    ui.setNextWidth(220.f);
    (void)ui.inputText("multi_qr_pin6", qr_pin6_input_, pin6_opts);
    ui.sameLine();
    if (ui.button("gen_multi_qr", "Vygenerovat Multi-QR").clicked) {
        auto entries = vault_.exportEntries();
        if (!entries.ok() || entries.value().empty()) {
            wipeString(qr_pin6_input_);
            status_message_  = "Pro Multi-QR export musí trezor obsahovat alespoň jednu položku.";
            status_is_error_ = true;
        } else {
            auto exp = apchat::totp::exportMultiQr(entries.value(), qr_pin6_input_);
            wipeString(qr_pin6_input_);
            if (!exp.ok()) {
                status_message_  = "Multi-QR export selhal (zadejte přesně 6 číslic PINu).";
                status_is_error_ = true;
            } else {
                qr_export_transfer_hex_ = bytesToHex(exp.value().transfer_id);
                qr_export_key_hex_      = bytesToHex(exp.value().qr_key.view());
                qr_export_frames_       = std::move(exp.value().qr_frames);
                qr_export_index_        = 0;
                status_message_         = "Multi-QR rámce připraveny k naskenování.";
                status_is_error_        = false;
            }
        }
    }

    if (!qr_export_frames_.empty()) {
        ui.spacing(6.f);
        if (qr_export_index_ < 0 || qr_export_index_ >= static_cast<int>(qr_export_frames_.size())) {
            qr_export_index_ = 0;
        }
        const std::string hdr = "QR rámec " + std::to_string(qr_export_index_ + 1) + " / " +
                                std::to_string(qr_export_frames_.size()) + " (ID přenosu: " +
                                qr_export_transfer_hex_ + ")";
        ui.text(hdr.c_str());
        (void)ithaca::view::qrCodeWidget(ui, "multi_qr_canvas",
                                         qr_export_frames_[static_cast<size_t>(qr_export_index_)], 210.f);
        if (qr_export_frames_.size() > 1) {
            (void)ui.pager("multi_qr_pager", qr_export_index_, static_cast<int>(qr_export_frames_.size()));
        }
        if (ui.button("copy_qr_key", "Zkopírovat klíč přenosu K_qr (30 s)").clicked) {
            services_.setSensitiveClipboardText(qr_export_key_hex_, 30000);
            status_message_  = "Klíč K_qr zkopírován do chráněné schránky (30 s).";
            status_is_error_ = false;
        }
        ui.sameLine();
        if (ui.button("clear_multi_qr", "Zavřít QR přenos").clicked) {
            wipeString(qr_export_key_hex_);
            for (auto& f : qr_export_frames_) wipeString(f);
            qr_export_frames_.clear();
        }
    }

    ui.spacing(12.f);
    ui.separatorText("Import Multi-QR rámců");
    ithaca::view::InputTextOptions frame_opts;
    frame_opts.hint = "Base45 rámec AQ1...";
    ui.setNextWidth(420.f);
    (void)ui.inputText("qr_import_frame", qr_import_frame_input_, frame_opts);
    ui.sameLine();
    if (ui.button("feed_qr_frame", "Přidat rámec").clicked) {
        const ithaca::Status st = qr_assembler_.addFrame(qr_import_frame_input_);
        wipeString(qr_import_frame_input_);
        if (st.ok()) {
            status_message_ = "Přijato rámců: " + std::to_string(qr_assembler_.receivedCount()) +
                              " / " + std::to_string(qr_assembler_.totalCount());
            status_is_error_ = false;
        } else {
            status_message_  = "Neplatný nebo nekompatibilní Multi-QR rámec.";
            status_is_error_ = true;
        }
    }

    if (qr_assembler_.isComplete()) {
        ithaca::view::InputTextOptions key_opts;
        key_opts.password = true;
        key_opts.hint     = "64-hex klíč K_qr";
        ui.setNextWidth(340.f);
        (void)ui.inputText("qr_import_key", qr_import_key_hex_, key_opts);

        ithaca::view::InputTextOptions ipin_opts;
        ipin_opts.password = true;
        ipin_opts.hint     = "6místný PIN";
        ui.setNextWidth(160.f);
        (void)ui.inputText("qr_import_pin6", qr_import_pin6_, ipin_opts);
        ui.sameLine();
        if (ui.button("finalize_qr_import", "Dokončit import Multi-QR").clicked) {
            std::array<uint8_t, 32> raw_key{};
            if (!parseHexFixed(qr_import_key_hex_, raw_key.data(), raw_key.size())) {
                status_message_  = "Klíč K_qr musí obsahovat přesně 64 hex znaků.";
                status_is_error_ = true;
            } else {
                auto dec = qr_assembler_.finalize(raw_key, qr_import_pin6_);
                ithaca::crypto::secureZero(raw_key.data(), raw_key.size());
                wipeString(qr_import_key_hex_);
                wipeString(qr_import_pin6_);
                if (!dec.ok()) {
                    status_message_  = "Ověření AEAD u Multi-QR přenosu selhalo.";
                    status_is_error_ = true;
                } else {
                    auto merged = apchat::totp::mergeTotpEntries(vault_, dec.value());
                    qr_assembler_ = apchat::totp::MultiQrAssembler{};
                    if (merged.ok() && vault_.save().ok()) {
                        refreshLiveCodes(now_ms_ / 1000ull);
                        active_tab_      = 0;
                        status_message_  = "Multi-QR import dokončen (" + std::to_string(merged.value().added) + " účtů).";
                        status_is_error_ = false;
                    }
                }
            }
        }
    }
}

void TotpHelperApp::drawUnlockedView(ithaca::view::Ui& ui) {
    static constexpr const char* kTabs[4] = {
        "Živé kódy",
        "Přidat účet",
        "Záloha .aptotp",
        "Multi-QR přenos",
    };
    (void)ui.tabBar("totp_tabs", kTabs, 4, active_tab_);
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
    const ithaca::view::Box full = ui.area();
    ithaca::view::PanelStyle root_style;
    root_style.background = true;
    root_style.padding    = 16.f;
    if (ui.beginPanel("totp_root", full, root_style)) {
        drawHeaderBar(ui);
        ui.spacing(6.f);
        if (!vault_.isUnlocked()) {
            drawLockedView(ui);
        } else {
            drawUnlockedView(ui);
        }

        if (!status_message_.empty()) {
            ui.statusBar(status_message_.c_str(),
                         status_is_error_ ? ithaca::view::StatusKind::Error : ithaca::view::StatusKind::Ok);
        } else {
            ui.statusBar(vault_.isUnlocked() ? "TOTP enkláva odemčena — ochrana schránky aktivní (30 s)"
                                             : "TOTP enkláva uzamčena",
                         ithaca::view::StatusKind::Info);
        }
        ui.endPanel();
    }
}

}  // namespace apchat::totp_helper
