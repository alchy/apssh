// @component apchat-app
// @purpose   Implementace desktopoveho C++20 GUI programu apchat (Varianta 2 UX): zive ChatServiceV2 + IthacaTransportAdapter (PlatformDeviceKeys + PlatformSecretStore C-07), 4-krokovy First-Run pruvodce (M-46) s _ap.<FQDN> DNS TXT a sibling IPC k apchat-totp-helper (M-15), 2-radkovy rostouci composer (1x/2x Enter + Precetl jsem + MediaGuard prilohy M-51), kanonicke QR pozvanky s kamerou a 2-fazovym safety_code (C-03, M-41), Pisu sam sobe + budiky, CS/EN lokalizace (L-28), 0 VoIP tlacitek (H-05) a asynchronni .apbackup (M-37).
// @depends   core, util, io, crypto, process, view, gui, ap_codec, ap_control, ap_device, ap_secure, apchat_modules, apchat_protocol_v2, apchat_store_v2, apchat_service_v2, apchat_transport_v2
// @thread    gui
#include "chat_gui_app.h"

#include <apchat/v2/frames.h>
#include <apchat/v2/invite.h>
#include <apchat/v2/media_guard.h>
#include <apchat/v2/migration.h>
#include <apchat/v2/store.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/control/messages.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/platform_secret_store.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/tls.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/process/process.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/utf8_path.h>
#include <ithaca/view/dialogs.h>
#include <ithaca/view/qr_code.h>
#include <ithaca/view/qr_decode.h>
#include <ithaca/view/widgets_ext.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace apchat::app {

namespace {

using Json = nlohmann::json;

constexpr int kExitFailed  = 1;
constexpr int kExitProfile = 4;

struct SystemSoundPreset {
    const char* key;
    const char* label_cs;
    const char* label_en;
    int         default_hz;
};

constexpr SystemSoundPreset kSystemSoundPresets[6] = {
    {"Systémový A", "Systémový A (440 Hz)", "System A (440 Hz)", 440},
    {"Systémový B", "Systémový B (528 Hz)", "System B (528 Hz)", 528},
    {"Systémový C", "Systémový C (587 Hz)", "System C (587 Hz)", 587},
    {"Systémový D", "Systémový D (659 Hz)", "System D (659 Hz)", 659},
    {"Systémový E", "Systémový E (740 Hz)", "System E (740 Hz)", 740},
    {"Systémový F", "Systémový F (880 Hz)", "System F (880 Hz)", 880},
};

uint64_t currentUnixMs() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto ms  = std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ull;
}

void wipeString(std::string& s) noexcept {
    if (!s.empty()) {
        ithaca::crypto::secureZero(s.data(), s.size());
        s.clear();
    }
}

std::string hexOf(std::span<const uint8_t> bytes) {
    return ithaca::ap::codec::toHexLower(bytes);
}

std::string trimAscii(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) sv.remove_suffix(1);
    return std::string(sv);
}

std::string toLowerAscii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return out;
}

std::string extractGatewayHost(std::string_view raw) {
    std::string s = trimAscii(raw);
    if (s.empty()) return "relay.example.test";
    if (s.rfind("https://", 0) == 0) s.erase(0, 8);
    else if (s.rfind("http://", 0) == 0) s.erase(0, 7);
    else if (s.rfind("wss://", 0) == 0) s.erase(0, 6);
    else if (s.rfind("ws://", 0) == 0) s.erase(0, 5);
    const auto slash = s.find('/');
    if (slash != std::string::npos) s.resize(slash);
    if (!s.empty() && s.front() == '[') {
        const auto close_b = s.find(']');
        return (close_b != std::string::npos && close_b > 1) ? s.substr(1, close_b - 1) : s;
    }
    const auto colon = s.rfind(':');
    if (colon != std::string::npos && colon > 0) {
        bool digits = (colon + 1 < s.size());
        for (size_t i = colon + 1; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') {
                digits = false;
                break;
            }
        }
        if (digits) s.resize(colon);
    }
    return s.empty() ? "relay.example.test" : s;
}

std::string normalizeGatewayEndpoint(std::string_view raw) {
    const std::string s = trimAscii(raw);
    if (s.empty()) return "relay.example.test:443";
    if (s.front() == '[') {
        const auto close_b = s.find(']');
        if (close_b != std::string::npos && close_b + 1 < s.size() && s[close_b + 1] == ':') return s;
        return s + ":443";
    }
    const auto colon = s.rfind(':');
    if (colon != std::string::npos && colon > 0) {
        bool digits = (colon + 1 < s.size());
        for (size_t i = colon + 1; i < s.size(); ++i) {
            if (s[i] < '0' || s[i] > '9') {
                digits = false;
                break;
            }
        }
        if (digits) return s;
    }
    return s + ":443";
}

std::string formatClockHm(uint64_t unix_ms) {
    const auto secs = static_cast<std::time_t>(unix_ms / 1000ull);
    std::tm local{};
#if defined(_WIN32)
    localtime_s(&local, &secs);
#else
    localtime_r(&secs, &local);
#endif
    char buf[16]{};
    std::strftime(buf, sizeof(buf), "%H:%M", &local);
    return buf;
}

std::string formatRelativeCountdown(uint64_t fire_at_ms, uint64_t now_ms, bool en) {
    if (fire_at_ms <= now_ms) return en ? "ringing now" : "zvoní nyní";
    const uint64_t diff_sec = (fire_at_ms - now_ms + 999ull) / 1000ull;
    if (diff_sec < 60ull) {
        return en ? ("in " + std::to_string(diff_sec) + " s") : ("za " + std::to_string(diff_sec) + " s");
    }
    const uint64_t mins = (diff_sec + 59ull) / 60ull;
    if (mins < 60ull) {
        return en ? ("in " + std::to_string(mins) + " min") : ("za " + std::to_string(mins) + " min");
    }
    const uint64_t hrs = mins / 60ull;
    const uint64_t rem = mins % 60ull;
    return en ? ("in " + std::to_string(hrs) + "h " + std::to_string(rem) + "m")
              : ("za " + std::to_string(hrs) + " h " + std::to_string(rem) + " min");
}

int findThemeIdx(ithaca::gui::ThemeId id) noexcept {
    for (int i = 0; i < 8; ++i) {
        if (kApchatCalmThemes[i].id == id) return i;
    }
    return 0;
}

std::string defaultApchatProfileDir() {
    const char* env_dir = std::getenv(ithaca::util::kConfigDirEnv);  // NOLINT(concurrency-mt-unsafe)
    std::string base    = (env_dir != nullptr && env_dir[0] != '\0')
                              ? std::string(env_dir)
                              : ithaca::util::defaultConfigDirCandidates(ithaca::util::ConfigDirScope::Local).primary;
    if (base.empty()) return "apchat-profile";
    return ithaca::util::u8str(ithaca::util::u8path(base) / "apchat");
}

std::string defaultTotpVaultPathForConfig() {
    const char* env_dir = std::getenv(ithaca::util::kConfigDirEnv);  // NOLINT(concurrency-mt-unsafe)
    std::string base    = (env_dir != nullptr && env_dir[0] != '\0')
                              ? std::string(env_dir)
                              : ithaca::util::defaultConfigDirCandidates(ithaca::util::ConfigDirScope::Local).primary;
    if (base.empty()) return "apchat.totp.vault";
    const auto dir = ithaca::util::u8path(base) / "apchat-totp";
    (void)ithaca::io::ensurePrivateDirectory(ithaca::util::u8str(dir));
    return ithaca::util::u8str(dir / "apchat.totp.vault");
}

std::optional<ithaca::crypto::X25519PublicKey> parseOptionalX25519Pin(std::string_view hex) {
    const std::string clean = trimAscii(hex);
    if (clean.empty()) return std::nullopt;
    auto bytes = ithaca::ap::codec::fromHex(clean);
    if (!bytes.ok() || bytes.value().size() != 32) return std::nullopt;
    ithaca::crypto::X25519PublicKey out{};
    std::copy(bytes.value().begin(), bytes.value().end(), out.begin());
    return out;
}

struct ParsedMessageUi {
    std::string        text;
    std::string        filename;
    std::string        mime;
    uint64_t           blob_size = 0;
    bool               has_blob  = false;
    apchat::v2::BlobId blob_id{};
};

ParsedMessageUi parseMessageForUi(const apchat::v2::MessageFrameV2& frame, bool en) {
    ParsedMessageUi out;
    auto dec = ithaca::ap::codec::decodeCbor(frame.payload_cbor);
    if (dec.ok() && dec.value().isMap()) {
        if (const auto* t = dec.value().find("text"); t != nullptr && t->isText()) {
            out.text = std::string(t->asText());
            return out;
        }
        if (const auto* f = dec.value().find("filename"); f != nullptr && f->isText()) {
            out.filename = std::string(f->asText());
        }
        if (const auto* m = dec.value().find("mime"); m != nullptr && m->isText()) {
            out.mime = std::string(m->asText());
        }
        if (const auto* sz = dec.value().find("size_bytes"); sz != nullptr && sz->isUnsigned()) {
            out.blob_size = sz->asUnsigned();
        }
        if (const auto* bid = dec.value().find("blob_id"); bid != nullptr && bid->isBytesOfSize(32)) {
            out.has_blob = true;
            std::copy(bid->asBytes().begin(), bid->asBytes().end(), out.blob_id.begin());
        }
        std::string cap;
        if (const auto* c = dec.value().find("caption"); c != nullptr && c->isText()) {
            cap = std::string(c->asText());
        }
        if (out.has_blob || !out.filename.empty()) {
            const bool is_big = out.blob_size > (8ull * 1024ull * 1024ull);
            const std::string tag = is_big ? (en ? "[Big Transfer] " : "[Velký přenos] ")
                                           : (en ? "[Attachment · EXIF stripped] " : "[Příloha · EXIF ořezáno] ");
            out.text = tag + (out.filename.empty() ? std::string("attachment") : out.filename);
            if (!cap.empty()) out.text += " — " + cap;
            return out;
        }
    }
    out.text = "[" + frame.kind + "]";
    return out;
}

class SingleLineProcessSink final : public ithaca::process::ILineSink {
public:
    void onStdoutLine(std::string_view line) override {
        if (!has_line) {
            first_line.assign(line.data(), line.size());
            has_line = true;
        }
    }
    void onStderrLine(std::string_view /*line*/) override {}

    bool        has_line = false;
    std::string first_line;
};

}  // namespace

ithaca::Result<PreparedChatGuiRuntime> prepareChatGuiRuntime(const ChatGuiConfig& config) {
    PreparedChatGuiRuntime out;
    out.profile_dir = config.profile_dir.empty() ? defaultApchatProfileDir() : config.profile_dir;
    out.store_dir   = config.store_dir.empty()
                          ? ithaca::util::u8str(ithaca::util::u8path(out.profile_dir) / "v2.store")
                          : config.store_dir;

    if (const ithaca::Status st = ithaca::io::ensurePrivateDirectory(out.profile_dir); !st.ok()) {
        return st;
    }
    if (const ithaca::Status st = ithaca::io::ensurePrivateDirectory(out.store_dir); !st.ok()) {
        return st;
    }

    // C-07: Master klic uloziste AeadVfs VYHRADNE z PlatformSecretStore (0 bajtu plaintext klice na disku!).
    ithaca::crypto::SecretBytes master_key;
    std::string                 secret_account;
    if (config.allow_software_keys) {
        // Izolovany headless C++ test: deterministicky/docasny klic bez zapisu do osobniho OS Keychainu vyvojare.
        const auto test_key_path = ithaca::util::u8path(out.store_dir) / ".test_ephemeral_mk";
        const std::string tkp    = ithaca::util::u8str(test_key_path);
        std::error_code ec;
        if (std::filesystem::is_regular_file(test_key_path, ec)) {
            auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), tkp, 64);
            if (!raw.ok() || raw.value().size() != 32) {
                return ithaca::makeError(ithaca::ErrorCode::Format, "invalid test store key");
            }
            master_key = ithaca::crypto::SecretBytes(raw.value());
            ithaca::crypto::secureZero(raw.value().data(), raw.value().size());
        } else {
            std::array<uint8_t, 32> rnd{};
            if (const ithaca::Status st = ithaca::crypto::randomBytes(rnd); !st.ok()) return st;
            master_key = ithaca::crypto::SecretBytes(rnd);
            ithaca::crypto::secureZero(rnd.data(), rnd.size());
            if (const ithaca::Status st = ithaca::io::writePrivateFile(tkp, master_key.view()); !st.ok()) return st;
        }
    } else {
        auto store_id = ithaca::crypto::PlatformDeviceKeys::profileIdFromDirectory(out.store_dir);
        if (!store_id.ok()) return store_id.error();
        secret_account = "store-master-key:" + store_id.value();
        auto loaded = ithaca::crypto::PlatformSecretStore::loadOrCreateSecret(
            apchat::v2::kApchatKeychainServiceName, secret_account, out.store_dir, 32);
        if (!loaded.ok()) return loaded.error();
        master_key = std::move(loaded.value());
    }

    // C-07: Klice zarizeni ECDSA/ECDH P-256 VYHRADNE pres PlatformDeviceKeys (fail-closed v produkci!).
    auto dk = apchat::v2::openProfileDeviceKeys(out.profile_dir, config.allow_software_keys);
    if (!dk.ok()) return dk.error();

    if (const auto* pdk = dynamic_cast<const ithaca::crypto::PlatformDeviceKeys*>(dk.value().get())) {
        out.enclave_store_kind = pdk->storeKind();
    } else {
        out.enclave_store_kind = config.allow_software_keys ? "software_test" : ithaca::crypto::PlatformSecretStore::backendName();
    }

    std::optional<ithaca::crypto::X25519PublicKey> parsed_pin;
    if (!trimAscii(config.primary_pin_hex).empty()) {
        parsed_pin = parseOptionalX25519Pin(config.primary_pin_hex);
        if (!parsed_pin.has_value()) {
            return ithaca::makeError(ithaca::ErrorCode::InvalidArgument,
                                     "primary gateway service key pin must be 64 hex characters");
        }
    }

    apchat::v2::ChatServiceV2Config svc_cfg;
    svc_cfg.store_dir           = out.store_dir;
    svc_cfg.master_key          = std::move(master_key);
    svc_cfg.shared_device_keys  = std::move(dk.value());
    svc_cfg.primary_relay       = config.primary_relay;
    svc_cfg.primary_service_key = parsed_pin;
    if (!trimAscii(config.secondary_relay).empty()) {
        apchat::v2::RelayEndpointConfig sec;
        sec.host                = trimAscii(config.secondary_relay);
        svc_cfg.secondary_relay = std::move(sec);
    }

    auto svc = apchat::v2::ChatServiceV2::open(std::move(svc_cfg));
    if (!svc.ok()) return svc.error();
    out.service = svc.take();

    if (!secret_account.empty()) {
        const std::string s_dir = out.store_dir;
        const std::string s_acc = secret_account;
        out.service->setSecretStoreDeleteCallback([s_dir, s_acc]() -> ithaca::Status {
            return ithaca::crypto::PlatformSecretStore::deleteSecret(
                apchat::v2::kApchatKeychainServiceName, s_acc, s_dir);
        });
    }

    apchat::v2::IthacaTransportConfig tcfg;
    tcfg.profile_dir                   = out.profile_dir;
    tcfg.default_realm                 = std::string(apchat::v2::kApchatDefaultRealm);
    tcfg.create_profile                = true;
    tcfg.log_to_profile                = true;
    tcfg.allow_software_keys_for_tests = config.allow_software_keys;
    tcfg.require_service_key_pin       = true;
    tcfg.allow_unverified_tofu         = false;
    tcfg.primary_relay                 = config.primary_relay;
    tcfg.primary_service_key           = parsed_pin;
    if (!trimAscii(config.secondary_relay).empty()) {
        ithaca::ap::transport::RelayEndpoint sec_ep;
        sec_ep.host          = trimAscii(config.secondary_relay);
        tcfg.secondary_relay = std::move(sec_ep);
    }

#if defined(APCHAT_ENABLE_TEST_HOOKS)
    if (const char* env_realm = std::getenv("AP_REALM"); env_realm != nullptr && env_realm[0] != '\0') {
        tcfg.default_realm = env_realm;
    }
    if (const char* env_root = std::getenv("APSSH_TEST_ROOT_FILE"); env_root != nullptr && env_root[0] != '\0') {
        std::ifstream ifs(ithaca::util::u8path(env_root), std::ios::binary);
        const std::vector<uint8_t> pem((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        auto trust = ithaca::crypto::TlsTrust::testRoot(pem);
        if (!trust.ok()) {
            (void)out.service->close();
            return trust.error();
        }
        tcfg.transport.trust = trust.take();
    }
#endif

    auto tr = apchat::v2::IthacaTransportAdapter::open(*out.service, std::move(tcfg));
    if (!tr.ok()) {
        (void)out.service->close();
        return tr.error();
    }
    out.transport = tr.take();

    auto& dev = out.transport->device();
    const auto dev_st = dev.status();
    if (dev_st.settings.role != ithaca::ap::control::DeviceRole::Client &&
        dev_st.registration == ithaca::ap::profile::RegistrationState::Unregistered) {
        (void)dev.setSetting("role", "client");
    }
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    if (const char* env_realm = std::getenv("AP_REALM"); env_realm != nullptr && env_realm[0] != '\0') {
        if (dev.status().registration == ithaca::ap::profile::RegistrationState::Unregistered) {
            (void)dev.setSetting("realm", env_realm);
        }
    }
#endif
    if (parsed_pin.has_value()) {
        if (const ithaca::Status pst = dev.setPrimaryServiceKeyPin(*parsed_pin); !pst.ok()) {
            (void)out.service->close();
            return pst;
        }
    }
    if (!config.primary_relay.empty()) {
        if (const ithaca::Status rst = dev.setSetting("relay", config.primary_relay); !rst.ok()) {
            (void)out.service->close();
            return rst;
        }
    }
    if (!config.device_name.empty() && dev.status().registration == ithaca::ap::profile::RegistrationState::Unregistered) {
        if (const ithaca::Status nst = dev.setSetting("name", config.device_name); !nst.ok()) {
            (void)out.service->close();
            return nst;
        }
    }
    if (!config.language.empty()) {
        if (const ithaca::Status lst = dev.setSetting("language", config.language); !lst.ok()) {
            (void)out.service->close();
            return lst;
        }
    }

    (void)out.transport->syncSelfIdentityFromDevice();
    (void)out.service->start();
    if (!config.no_connect && !dev.status().settings.relay.empty()) {
        (void)out.transport->connect();
    }

    return out;
}

// ---- ChatGuiApp ----------------------------------------------------------------------------------

ChatGuiApp::ChatGuiApp(ithaca::gui::AppServices& services,
                       ChatGuiConfig             config,
                       PreparedChatGuiRuntime    runtime)
    : services_(services),
      config_(std::move(config)),
      service_(std::move(runtime.service)),
      transport_(std::move(runtime.transport)),
      enclave_store_kind_(std::move(runtime.enclave_store_kind)),
      theme_index_(findThemeIdx(config_.initial_theme)) {
    config_.profile_dir = std::move(runtime.profile_dir);
    config_.store_dir   = std::move(runtime.store_dir);
    if (config_.totp_vault_path.empty()) {
        config_.totp_vault_path = defaultTotpVaultPathForConfig();
    }

    (void)services_.setScreenCaptureProtected(true);
    screen_capture_protected_ = true;

    // Vychozi konfigurace 5 kategorii notifikacnich zvuku (0 VoIP hovoru — H-05!).
    sound_categories_ = {{
        {"dm", "Zpráva 1:1", "1:1 Message", "Přímá šifrovaná zpráva", "Direct encrypted message", 0, 440, false, ""},
        {"group", "Skupina", "Group", "Zpráva ve skupině (max 32 členů)", "Group message (max 32 members)", 1, 528, false, ""},
        {"online", "Kontakt je online", "Contact is Online", "Lokální Online alert po >30 min offline", "Local Online alert after >30m offline", 0, 440, false, ""},
        {"big", "Velká příloha", "Large Attachment", "Big Transfer (> 8 MB) dokončen", "Big Transfer (> 8 MB) ready", 2, 587, false, ""},
        {"reminder", "Připomínka / Budík", "Reminder / Alarm", "Opakované upozornění do potvrzení", "Repeating alert until confirmed", 4, 740, true, ""},
    }};

    if (!config_.language.empty()) {
        lang_ = (config_.language == "en") ? "en" : "cs";
    } else if (transport_ && transport_->hasDevice() && !transport_->device().status().settings.language.empty()) {
        lang_ = (transport_->device().status().settings.language == "en") ? "en" : "cs";
    }

    loadPersistedUiSettings();

    if (auto sc = apchat::v2::selfConversationIdV2(service_->selfUserFp()); sc.ok()) {
        self_notes_conv_id_ = sc.value();
        selected_conv_id_   = sc.value();
    }
    active_pad_id_.fill(0x01);
    reminder_weekdays_mask_ = apchat::v2::kWeekdayMon | apchat::v2::kWeekdayWed | apchat::v2::kWeekdayFri;

    backup_path_input_ = ithaca::util::u8str(ithaca::util::u8path(config_.profile_dir) / "zaloha.apbackup");

    if (transport_ && transport_->hasDevice()) {
        const auto st      = transport_->device().status();
        relay_input_       = st.settings.relay.empty() ? "relay.example.test" : st.settings.relay;
        device_name_input_ = st.settings.name.empty() ? "Desktop" : st.settings.name;
        device_configured_ = (st.registration == ithaca::ap::profile::RegistrationState::Registered);
        if (device_configured_) {
            account_email_input_ = st.user_id;
            wizard_step_         = 3;
            main_tab_            = static_cast<int>(ChatMainTab::Chats);
        } else {
            wizard_step_ = 0;
        }
    } else {
        relay_input_       = config_.primary_relay.empty() ? "relay.example.test" : config_.primary_relay;
        device_name_input_ = config_.device_name.empty() ? "Desktop" : config_.device_name;
        device_configured_ = false;
    }
    secondary_relay_input_ = config_.secondary_relay;
    manual_pin_input_      = config_.primary_pin_hex;
    if (account_email_input_.empty()) {
        account_email_input_ = "uzivatel@example.test";
    }
    my_invite_name_ = device_name_input_;
    pad_title_input_ = tr("Osobní poznámky", "Personal notes");

    startTotpIpcWorker();
    enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});

    refreshSnapshots();
    refreshActiveConversationHistory();
}

ChatGuiApp::~ChatGuiApp() {
    onShutdown();
}

void ChatGuiApp::loadPersistedUiSettings() {
    if (!service_ || service_->isClosed()) return;
    auto app_st = service_->loadAppSettings();
    if (!app_st.ok()) return;
    const auto& st   = app_st.value();
    invisible_mode_  = st.is_invisible;
    sleep_mode_      = st.is_sleep;
    if (st.lock_screen_privacy == "full") lock_privacy_mode_ = 0;
    else if (st.lock_screen_privacy == "hidden") lock_privacy_mode_ = 2;
    else lock_privacy_mode_ = 1;

    if (!st.notification_sounds_json.empty()) {
        Json j = Json::parse(st.notification_sounds_json.begin(), st.notification_sounds_json.end(),
                             nullptr, /*allow_exceptions=*/false);
        if (!j.is_discarded() && j.is_object()) {
            if (j.contains("imported") && j["imported"].is_array()) {
                imported_sounds_.clear();
                for (const auto& it : j["imported"]) {
                    if (it.is_string()) imported_sounds_.push_back(it.get<std::string>());
                }
            }
            if (j.contains("categories") && j["categories"].is_object()) {
                for (auto& cat : sound_categories_) {
                    if (j["categories"].contains(cat.id) && j["categories"][cat.id].is_object()) {
                        const auto& cj = j["categories"][cat.id];
                        cat.preset_idx = std::max(0, cj.value("preset_idx", cat.preset_idx));
                        cat.freq_hz    = std::clamp(cj.value("freq_hz", cat.freq_hz), 260, 1100);
                        cat.loop       = cj.value("loop", cat.loop);
                        cat.imported_file = cj.value("imported_file", cat.imported_file);
                    }
                }
            }
        }
    }
}

void ChatGuiApp::persistUiSettings() {
    if (!service_ || service_->isClosed()) return;
    apchat::v2::AppSettingsRecord rec;
    if (auto cur = service_->loadAppSettings(); cur.ok()) {
        rec = cur.value();
    }
    rec.is_invisible = invisible_mode_;
    rec.is_sleep     = sleep_mode_;
    rec.lock_screen_privacy =
        (lock_privacy_mode_ == 0) ? "full" : ((lock_privacy_mode_ == 2) ? "hidden" : "sender");

    rec.theme_mode = (theme_index_ % 2 == 0) ? "dark" : "light";
    if (theme_index_ <= 1) rec.palette = "terracotta";
    else if (theme_index_ <= 3) rec.palette = "nocturno";
    else if (theme_index_ <= 5) rec.palette = "niceday";
    else rec.palette = "slate";

    Json sj = Json::object();
    sj["imported"]   = imported_sounds_;
    Json cats        = Json::object();
    for (const auto& c : sound_categories_) {
        cats[c.id] = Json{
            {"preset_idx", c.preset_idx},
            {"freq_hz", c.freq_hz},
            {"loop", c.loop},
            {"imported_file", c.imported_file},
        };
    }
    sj["categories"] = std::move(cats);
    rec.notification_sounds_json = sj.dump();
    (void)service_->saveAppSettings(rec);
}

void ChatGuiApp::wipeSensitiveFields() noexcept {
    wipeString(totp_code_input_);
    wipeString(existing_totp_secret_input_);
    wipeString(gateway_totp_uri_received_);
    wipeString(backup_passphrase_input_);
    wipeString(peer_invite_code_input_);
    wipeString(peer_invite_box_a_hex_input_);
    wipeString(peer_box_b_hex_input_);
    wipeString(pending_verify_safety_input_);
}

void ChatGuiApp::onShutdown() {
    closeContactQrCamera();
    wipeSensitiveFields();
    stopTotpIpcWorker();

    std::vector<std::thread> workers;
    {
        std::lock_guard<std::mutex> lk(bg_mutex_);
        workers.swap(bg_threads_);
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }

    if (transport_) {
        transport_->disconnect();
    }
    if (service_ && !service_->isClosed()) {
        (void)service_->close();
    }
}

void ChatGuiApp::enqueueBackgroundJob(std::string busy_label,
                                      std::function<std::pair<bool, std::string>()> fn) {
    if (bg_busy_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lk(bg_mutex_);
        bg_busy_label_ = std::move(busy_label);
    }
    std::lock_guard<std::mutex> lk(bg_mutex_);
    bg_threads_.emplace_back([this, task = std::move(fn)]() mutable {
        std::pair<bool, std::string> res = task();
        {
            std::lock_guard<std::mutex> rlk(bg_mutex_);
            bg_results_.push_back(std::move(res));
        }
        bg_busy_.store(false, std::memory_order_release);
    });
}

void ChatGuiApp::drainBackgroundResults() {
    std::deque<std::pair<bool, std::string>> done;
    {
        std::lock_guard<std::mutex> lk(bg_mutex_);
        done.swap(bg_results_);
    }
    for (auto& [ok, msg] : done) {
        status_line_     = std::move(msg);
        status_is_error_ = !ok;
        refreshSnapshots();
        refreshActiveConversationHistory();
    }
}

// ---- Bezpecny sibling IPC klient k apchat-totp-helper (M-15) -------------------------------------

void ChatGuiApp::startTotpIpcWorker() {
    totp_ipc_stopping_.store(false, std::memory_order_release);
    totp_ipc_thread_ = std::thread([this]() {
        ithaca::process::Process proc;

        auto ensure_started = [&]() -> bool {
            if (proc.running()) return true;
            // M-15: VYHRADNE resolveSiblingExecutable + search_path=false + clear_environment=true!
            auto sibling = ithaca::process::resolveSiblingExecutable("apchat-totp-helper");
            if (!sibling.ok()) {
                std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
                totp_ipc_notice_ = (lang_ == "en")
                                       ? "Sibling executable apchat-totp-helper was not found next to apchat."
                                       : "Sousední program apchat-totp-helper nebyl nalezen vedle apchat.";
                totp_ipc_notice_err_ = true;
                return false;
            }
            ithaca::process::ProcessSpec pspec;
            pspec.args = {
                ithaca::util::u8str(sibling.value()),
                "--vault",
                config_.totp_vault_path,
                "--lang",
                lang_,
                "--ipc-stdio",
            };
            pspec.search_path       = false;
            pspec.clear_environment = true;
            pspec.open_stdin        = true;
            if (!proc.start(pspec).ok()) {
                std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
                totp_ipc_notice_ = (lang_ == "en")
                                       ? "Failed to launch isolated apchat-totp-helper process."
                                       : "Nepodařilo se spustit izolovaný proces apchat-totp-helper.";
                totp_ipc_notice_err_ = true;
                return false;
            }
            totp_helper_running_.store(true, std::memory_order_release);
            return true;
        };

        while (!totp_ipc_stopping_.load(std::memory_order_acquire)) {
            TotpIpcRequest req;
            bool has_req = false;
            {
                std::unique_lock<std::mutex> lk(totp_ipc_mutex_);
                totp_ipc_cv_.wait_for(lk, std::chrono::milliseconds(150), [&]() {
                    return totp_ipc_stopping_.load(std::memory_order_acquire) || !totp_ipc_queue_.empty();
                });
                if (totp_ipc_stopping_.load(std::memory_order_acquire)) break;
                if (!totp_ipc_queue_.empty()) {
                    req = std::move(totp_ipc_queue_.front());
                    totp_ipc_queue_.pop_front();
                    has_req = true;
                }
            }

            if (!has_req) {
                if (proc.running()) {
                    (void)proc.pump(nullptr, 10);
                    if (!proc.running()) {
                        totp_helper_running_.store(false, std::memory_order_release);
                        totp_vault_unlocked_.store(false, std::memory_order_release);
                    }
                }
                continue;
            }

            if (!ensure_started()) {
                wipeString(req.otpauth_uri);
                wipeString(req.secret);
                continue;
            }

            Json payload = Json{{"cmd", req.cmd}};
            if (!req.host.empty()) payload["host"] = req.host;
            if (!req.account.empty()) payload["account"] = req.account;
            if (!req.otpauth_uri.empty()) payload["otpauth_uri"] = req.otpauth_uri;
            if (!req.secret.empty()) payload["secret"] = req.secret;

            std::string wire = payload.dump();
            for (auto& [_, v] : payload.items()) {
                if (v.is_string()) {
                    auto& s = v.get_ref<std::string&>();
                    if (!s.empty()) ithaca::crypto::secureZero(s.data(), s.size());
                }
            }
            wipeString(req.otpauth_uri);
            wipeString(req.secret);

            const ithaca::Status wst = proc.writeLine(wire);
            wipeString(wire);
            if (!wst.ok()) {
                proc.terminate();
                (void)proc.pump(nullptr, 100);
                totp_helper_running_.store(false, std::memory_order_release);
                continue;
            }

            SingleLineProcessSink sink;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
            while (!sink.has_line && !totp_ipc_stopping_.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline) {
                if (!proc.pump(&sink, 40) && !sink.has_line) break;
            }
            if (!proc.running()) {
                totp_helper_running_.store(false, std::memory_order_release);
            }
            if (!sink.has_line) continue;

            Json resp = Json::parse(sink.first_line.begin(), sink.first_line.end(),
                                    nullptr, /*allow_exceptions=*/false);
            wipeString(sink.first_line);
            if (resp.is_discarded() || !resp.is_object()) continue;

            const bool ok = resp.value("ok", false);
            if (resp.contains("initialized") && resp["initialized"].is_boolean()) {
                totp_vault_initialized_.store(resp["initialized"].get<bool>(), std::memory_order_release);
            }
            if (resp.contains("unlocked") && resp["unlocked"].is_boolean()) {
                totp_vault_unlocked_.store(resp["unlocked"].get<bool>(), std::memory_order_release);
            }

            std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
            if (req.cmd == "autofill_code") {
                if (ok && resp.contains("code") && resp["code"].is_string()) {
                    wipeString(totp_autofilled_code_);
                    totp_autofilled_code_ = resp["code"].get<std::string>();
                    auto& raw_c = resp["code"].get_ref<std::string&>();
                    if (!raw_c.empty()) ithaca::crypto::secureZero(raw_c.data(), raw_c.size());
                    totp_ipc_notice_ = (lang_ == "en")
                                           ? "6-digit TOTP code auto-filled from isolated TOTP vault."
                                           : "6místný TOTP kód byl automaticky doplněn z izolovaného trezoru.";
                    totp_ipc_notice_err_ = false;
                } else {
                    const std::string err = resp.value("error", "");
                    if (err == "vault_locked") {
                        totp_ipc_notice_ = (lang_ == "en")
                                               ? "TOTP vault is locked — unlock it in apchat-totp-helper first."
                                               : "TOTP trezor je uzamčen — nejprve jej odemkněte v okně TOTP trezoru.";
                    } else {
                        totp_ipc_notice_ = (lang_ == "en")
                                               ? "No matching TOTP key found for this gateway/account in vault."
                                               : "V TOTP trezoru nebyl nalezen klíč pro tuto bránu a účet.";
                    }
                    totp_ipc_notice_err_ = true;
                }
            } else if (req.cmd == "store_gateway_totp") {
                if (ok) {
                    totp_ipc_notice_ = (lang_ == "en")
                                           ? "Gateway TOTP key saved into isolated TOTP vault."
                                           : "TOTP klíč brány byl bezpečně uložen do izolovaného trezoru.";
                    totp_ipc_notice_err_ = false;
                } else {
                    totp_ipc_notice_ = (lang_ == "en")
                                           ? "Unlock the TOTP vault first to store the gateway TOTP key."
                                           : "Pro uložení TOTP klíče brány nejprve odemkněte TOTP trezor.";
                    totp_ipc_notice_err_ = true;
                }
            } else if (req.cmd == "open_ui" && ok) {
                totp_ipc_notice_ = (lang_ == "en")
                                       ? "Opened isolated apchat-totp-helper window."
                                       : "Otevřeno samostatné okno apchat-totp-helper.";
                totp_ipc_notice_err_ = false;
            }
        }

        if (proc.running()) {
            proc.closeStdin();
            if (!proc.pump(nullptr, 200) || proc.running()) {
                proc.terminate();
                (void)proc.pump(nullptr, 250);
            }
        }
        totp_helper_running_.store(false, std::memory_order_release);
    });
}

void ChatGuiApp::stopTotpIpcWorker() {
    totp_ipc_stopping_.store(true, std::memory_order_release);
    totp_ipc_cv_.notify_all();
    if (totp_ipc_thread_.joinable()) {
        totp_ipc_thread_.join();
    }
    std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
    for (auto& r : totp_ipc_queue_) {
        wipeString(r.otpauth_uri);
        wipeString(r.secret);
    }
    totp_ipc_queue_.clear();
    wipeString(totp_autofilled_code_);
}

void ChatGuiApp::enqueueTotpIpc(TotpIpcRequest req) {
    {
        std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
        totp_ipc_queue_.push_back(std::move(req));
    }
    totp_ipc_cv_.notify_one();
}

ithaca::Status ChatGuiApp::launchTotpHelperWindow() {
    enqueueTotpIpc(TotpIpcRequest{"open_ui", {}, {}, {}, {}});
    enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});
    status_line_     = tr("Otevírám samostatný izolovaný proces apchat-totp-helper…",
                          "Opening isolated apchat-totp-helper process…");
    status_is_error_ = false;
    return ithaca::okStatus();
}

// ---- Kamera pro QR pozvanky kontaktu (apchat://invite/v2/<41-char>) ------------------------------

void ChatGuiApp::openContactQrCamera() {
    closeContactQrCamera();
    contact_camera_fallback_.clear();
    const auto devs = ithaca::gui::CameraCapture::listDevices();
    if (devs.empty()) {
        contact_camera_fallback_ = tr(
            "Kamera není připojena. Vložte prosím 41znakový kód pozvánky nebo URI apchat://invite/v2/… níže.",
            "No camera detected. Please paste the 41-character invite code or apchat://invite/v2/… URI below.");
        return;
    }
    const ithaca::Status st = contact_camera_.open(0, 640, 480);
    if (!st.ok() || contact_camera_.permission() == ithaca::gui::CameraPermission::Denied) {
        contact_camera_.close();
        contact_camera_fallback_ = tr(
            "Přístup ke kameře byl odepřen. Vložte 41znakový kód pozvánky ručně níže.",
            "Camera permission denied. Paste the 41-character invite code manually below.");
        return;
    }
    contact_camera_open_ = true;
}

void ChatGuiApp::closeContactQrCamera() noexcept {
    if (contact_camera_.isOpen()) {
        contact_camera_.close();
    }
    contact_camera_open_           = false;
    synthetic_contact_camera_open_ = false;
    if (contact_camera_tex_.valid()) {
        services_.images().release(contact_camera_tex_);
        contact_camera_tex_ = ithaca::view::ImageId{};
    }
    if (!contact_camera_rgba_.pixels.empty()) {
        ithaca::crypto::secureZero(contact_camera_rgba_.pixels.data(), contact_camera_rgba_.pixels.size());
        contact_camera_rgba_ = ithaca::io::Image{};
    }
}

void ChatGuiApp::handleDecodedContactQr(std::string payload) {
    const std::string clean = trimAscii(payload);
    wipeString(payload);
    if (clean.empty()) return;

    auto parsed = service_->parseInvite(clean);
    if (!parsed.ok()) {
        status_line_     = tr("Naskenovaný QR kód není platná pozvánka apchat://invite/v2/…",
                              "Scanned QR code is not a valid apchat://invite/v2/… invite.");
        status_is_error_ = true;
        return;
    }
    peer_invite_code_input_ = clean;
    closeContactQrCamera();
    if (transport_) {
        (void)transport_->fetchInvite(parsed.value().handle);
    }
    status_line_ = tr("QR pozvánka kontaktu načtena z kamery — zkontrolujte a přijměte pozvánku.",
                      "Contact QR invite scanned from camera — review and accept the invite.");
    status_is_error_ = false;
}

void ChatGuiApp::pollContactQrCamera() {
    if (!contact_camera_open_ || !contact_camera_.isOpen()) return;
    if (contact_camera_.permission() == ithaca::gui::CameraPermission::Denied) {
        closeContactQrCamera();
        contact_camera_fallback_ = tr("Přístup ke kameře byl odepřen.", "Camera permission denied.");
        return;
    }
    if (!contact_camera_.pollFrame(contact_camera_rgba_)) return;
    if (contact_camera_rgba_.width <= 0 || contact_camera_rgba_.height <= 0 ||
        contact_camera_rgba_.pixels.empty()) {
        return;
    }
    if (!contact_camera_tex_.valid()) {
        if (auto created = services_.images().create(contact_camera_rgba_); created.ok()) {
            contact_camera_tex_ = created.value();
        }
    } else {
        (void)services_.images().update(contact_camera_tex_, contact_camera_rgba_);
    }
    auto dec = ithaca::view::decodeQrImageRgba(
        contact_camera_rgba_.pixels.data(),
        contact_camera_rgba_.width,
        contact_camera_rgba_.height,
        contact_camera_rgba_.width * 4);
    if (dec.ok()) {
        handleDecodedContactQr(std::move(dec.value()));
    }
}

ithaca::ap::device::GatewayState ChatGuiApp::effectiveGatewayState() const noexcept {
    if (gateway_override_.has_value()) {
        return *gateway_override_;
    }
    if (transport_ && transport_->hasDevice()) {
        return transport_->device().status().gateway_state;
    }
    return ithaca::ap::device::GatewayState::Unconfigured;
}

#if defined(APCHAT_BUILDING_GUI_TESTS)
void ChatGuiApp::selectMainTab(int tab) noexcept {
    const int clamped = std::clamp(tab, 0, 3);
    if (clamped != main_tab_) {
        if (main_tab_ == static_cast<int>(ChatMainTab::Settings) ||
            clamped == static_cast<int>(ChatMainTab::Settings)) {
            settings_category_  = 0;
            confirm_wipe_armed_ = false;
            settings_adv_open_  = false;
        }
        main_tab_ = clamped;
    }
}

void ChatGuiApp::setLanguage(std::string lang) {
    lang_ = (lang == "en") ? "en" : "cs";
    if (transport_ && transport_->hasDevice()) {
        (void)transport_->device().setSetting("language", lang_);
    }
}

void ChatGuiApp::setComposerText(std::string text) {
    prev_chat_input_ = chat_input_;
    chat_input_      = std::move(text);
    applyComposerEnterLogic(prev_chat_input_);
    prev_chat_input_ = chat_input_;
}

void ChatGuiApp::submitComposerAction() {
    executeComposerSubmit();
}

ithaca::Status ChatGuiApp::sendTextToSelfNotes(std::string_view text) {
    auto res = service_->sendText(self_notes_conv_id_, text);
    if (!res.ok()) return res.error();
    selected_conv_id_ = self_notes_conv_id_;
    refreshSnapshots();
    refreshActiveConversationHistory();
    return ithaca::okStatus();
}

ithaca::Status ChatGuiApp::generateInvite(std::string_view display_name) {
    auto created = transport_ ? transport_->createInvite(display_name) : service_->createInvite(display_name);
    if (!created.ok()) created = service_->createInvite(display_name);
    if (!created.ok()) return created.error();
    created_invite_code_      = created.value().code;
    created_invite_uri_       = created.value().uri;
    created_invite_handle_    = created.value().handle;
    created_invite_box_a_hex_ = hexOf(created.value().box_a);
    contact_qr_panel_open_    = true;
    return ithaca::okStatus();
}

void ChatGuiApp::openSyntheticContactCamera() {
    closeContactQrCamera();
    contact_qr_panel_open_         = true;
    synthetic_contact_camera_open_ = true;
}

ithaca::Status ChatGuiApp::feedContactCameraRgbaFrame(const ithaca::io::Image& rgba_frame) {
    if (!synthetic_contact_camera_open_ && !contact_camera_open_) {
        return ithaca::makeError(ithaca::ErrorCode::InvalidArgument, "contact camera is not open");
    }
    contact_camera_rgba_ = rgba_frame;
    if (!contact_camera_tex_.valid()) {
        if (auto created = services_.images().create(contact_camera_rgba_); created.ok()) {
            contact_camera_tex_ = created.value();
        }
    } else {
        (void)services_.images().update(contact_camera_tex_, contact_camera_rgba_);
    }
    auto dec = ithaca::view::decodeQrImageRgba(
        contact_camera_rgba_.pixels.data(),
        contact_camera_rgba_.width,
        contact_camera_rgba_.height,
        contact_camera_rgba_.width * 4);
    if (!dec.ok()) return dec.error();
    handleDecodedContactQr(std::move(dec.value()));
    return ithaca::okStatus();
}

void ChatGuiApp::waitBackgroundTasks() {
    for (int i = 0; i < 400 && bg_busy_.load(std::memory_order_acquire); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    drainBackgroundResults();
}
#endif

void ChatGuiApp::pumpDeviceEventsNonBlocking() {
    if (!transport_ || !transport_->hasDevice()) return;
    auto& dev = transport_->device();
    for (const auto& ev : dev.waitEvents(0)) {
        if (const auto* reg_started = std::get_if<ithaca::ap::device::RegistrationStarted>(&ev)) {
            registration_code_shown_ = reg_started->registration_code;
        } else if (std::holds_alternative<ithaca::ap::device::RegistrationEmailConfirmed>(ev)) {
            wizard_account_verified_ = true;
        } else if (const auto* reg_done = std::get_if<ithaca::ap::device::RegistrationCompleted>(&ev)) {
            account_email_input_     = reg_done->user_id;
            wizard_account_verified_ = true;
            wizard_step_             = 3;
            (void)transport_->syncSelfIdentityFromDevice();
            status_line_     = tr("Účet byl úspěšně zaregistrován.", "Account registered successfully.");
            status_is_error_ = false;
        } else if (std::holds_alternative<ithaca::ap::device::DeviceAddStarted>(ev)) {
            wizard_account_verified_ = true;
        } else if (std::holds_alternative<ithaca::ap::device::PairingCodeReady>(ev)) {
            wizard_step_ = 2;
        } else if (const auto* add_done = std::get_if<ithaca::ap::device::DeviceAddCompleted>(&ev)) {
            account_email_input_     = add_done->user_id;
            wizard_account_verified_ = true;
            wizard_step_             = 3;
            (void)transport_->syncSelfIdentityFromDevice();
            status_line_     = tr("Zařízení bylo úspěšně připojeno k účtu.",
                                  "Device successfully added to account.");
            status_is_error_ = false;
        } else if (const auto* req = std::get_if<ithaca::ap::device::DeviceAddRequested>(&ev)) {
            PendingPairApproval item;
            item.pairing_id             = req->pairing_id;
            item.device_name            = req->device_name;
            item.pairing_code_formatted = ithaca::ap::secure::fingerprintDisplay(req->pairing_code);
            pending_approvals_.push_back(std::move(item));
        } else if (const auto* incoming = std::get_if<ithaca::ap::device::IncomingSession>(&ev)) {
            if (incoming->application != apchat::v2::kApchatApplicationName) {
                (void)dev.rejectIncoming(incoming->session_id);
            }
        }
    }
}

void ChatGuiApp::refreshSnapshots() {
    if (!service_ || service_->isClosed() || !service_->isStoreOpen()) return;

    if (auto convs = service_->conversations(); convs.ok()) {
        conversations_ = std::move(convs.value());
    }
    bool has_notes = false;
    for (auto& c : conversations_) {
        if (c.conv_id == self_notes_conv_id_) {
            c.title   = tr("Píšu sám sobě", "Note to self");
            has_notes = true;
            break;
        }
    }
    if (!has_notes) {
        apchat::v2::ConversationRecord notes;
        notes.conv_id = self_notes_conv_id_;
        notes.kind    = apchat::v2::ConversationKindV2::Self;
        notes.title   = tr("Píšu sám sobě", "Note to self");
        conversations_.insert(conversations_.begin(), std::move(notes));
    }

    if (auto cts = service_->listContacts(); cts.ok()) {
        contacts_ = std::move(cts.value());
    }
    const apchat::v2::ConversationId pad_conv =
        (pad_scope_ == 0) ? self_notes_conv_id_ : selected_conv_id_;
    if (auto pads = service_->listScratchpads(pad_conv); pads.ok()) {
        scratchpads_ = std::move(pads.value());
    }
    if (show_pad_revisions_) {
        if (auto revs = service_->listScratchpadRevisions(pad_conv, active_pad_id_); revs.ok()) {
            pad_revisions_ = std::move(revs.value());
        }
    }
    reminders_     = service_->listReminders(selected_conv_id_);
    all_reminders_ = service_->listReminders(std::nullopt);
}

void ChatGuiApp::refreshActiveConversationHistory() {
    if (!service_ || service_->isClosed() || !service_->isStoreOpen()) return;
    auto page = service_->historyPage(selected_conv_id_, 100);
    if (!page.ok()) return;

    const bool en = (lang_ == "en");
    std::vector<UiMessageRow> rows;
    rows.reserve(page.value().messages.size());
    for (auto it = page.value().messages.rbegin(); it != page.value().messages.rend(); ++it) {
        ParsedMessageUi parsed = parseMessageForUi(it->frame, en);
        UiMessageRow row;
        row.seq        = it->frame.seq;
        row.sent_at_ms = it->frame.sent_at_ms;
        row.own        = (it->frame.origin_device_id == service_->deviceId());
        row.kind       = it->frame.kind;
        row.text       = std::move(parsed.text);
        row.filename   = std::move(parsed.filename);
        row.mime       = std::move(parsed.mime);
        row.blob_size  = parsed.blob_size;
        row.has_blob   = parsed.has_blob;
        row.blob_id    = parsed.blob_id;
        rows.push_back(std::move(row));
    }
    active_messages_ = std::move(rows);
}

void ChatGuiApp::onFrameBegin(const ithaca::view::FrameInfo& /*frame*/) {
    if (!service_ || service_->isClosed()) return;

    drainBackgroundResults();
    pumpDeviceEventsNonBlocking();
    pollContactQrCamera();

    // Prevezmeme asynchronni vysledky z apchat-totp-helper IPC.
    {
        std::lock_guard<std::mutex> lk(totp_ipc_mutex_);
        if (!totp_autofilled_code_.empty()) {
            wipeString(totp_code_input_);
            totp_code_input_ = totp_autofilled_code_;
            wipeString(totp_autofilled_code_);
        }
        if (!totp_ipc_notice_.empty()) {
            status_line_     = std::move(totp_ipc_notice_);
            status_is_error_ = totp_ipc_notice_err_;
            totp_ipc_notice_.clear();
        }
    }

    // Asynchronni vysledky nativnich OS dialogu souboru.
    std::vector<std::string> picked;
    if (attach_dialog_ticket_ != 0 && services_.dialogs().take(attach_dialog_ticket_, picked)) {
        attach_dialog_ticket_ = 0;
        if (!picked.empty()) attachment_path_input_ = picked.front();
    }
    picked.clear();
    if (sound_dialog_ticket_ != 0 && services_.dialogs().take(sound_dialog_ticket_, picked)) {
        sound_dialog_ticket_ = 0;
        if (!picked.empty()) import_sound_path_input_ = picked.front();
    }
    picked.clear();
    if (backup_dialog_ticket_ != 0 && services_.dialogs().take(backup_dialog_ticket_, picked)) {
        backup_dialog_ticket_ = 0;
        if (!picked.empty()) backup_path_input_ = picked.front();
    }

    const auto evs = service_->drainEvents();
    for (const auto& ev : evs) {
        if (const auto* reg = std::get_if<apchat::v2::RegistrationUpdatedEvent>(&ev)) {
            if (!reg->totp_uri.empty()) {
                wipeString(gateway_totp_uri_received_);
                gateway_totp_uri_received_ = reg->totp_uri;
            }
            if (reg->state == "completed" || reg->state == "device_add_completed") {
                wizard_account_verified_ = true;
                wizard_step_             = 3;
            }
        } else if (const auto* inv = std::get_if<apchat::v2::InviteUpdatedEvent>(&ev)) {
            if (inv->state == "fetched" && !inv->box_a.empty()) {
                peer_invite_box_a_hex_input_ = hexOf(inv->box_a);
            } else if (inv->state == "accepted" && !inv->box_b.empty()) {
                peer_box_b_hex_input_ = hexOf(inv->box_b);
            }
        }
    }

    const uint64_t now_ms = currentUnixMs();
    if (!evs.empty() || now_ms - last_poll_ms_ >= 1000ull) {
        (void)service_->tickReminders(now_ms);
        if (isWizardOpen() && totp_helper_running_.load(std::memory_order_acquire)) {
            enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});
        }
        refreshSnapshots();
        refreshActiveConversationHistory();
        last_poll_ms_ = now_ms;
    }
}

void ChatGuiApp::applyComposerEnterLogic(std::string_view prev_text) {
    // 1x Enter = novy radek (\n) a narust vysky; 2x po sobe jdouci Enter = odeslani zpravy!
    const bool now_double_enter =
        chat_input_.size() >= 2 &&
        chat_input_[chat_input_.size() - 1] == '\n' &&
        chat_input_[chat_input_.size() - 2] == '\n';
    const bool was_double_enter =
        prev_text.size() >= 2 &&
        prev_text[prev_text.size() - 1] == '\n' &&
        prev_text[prev_text.size() - 2] == '\n';
    if (chat_input_.size() > prev_text.size() && now_double_enter && !was_double_enter) {
        const std::string body = trimAscii(std::string_view(chat_input_).substr(0, chat_input_.size() - 2));
        if (!body.empty()) {
            chat_input_ = body;
            executeComposerSubmit();
        } else {
            chat_input_.clear();
        }
    }
}

void ChatGuiApp::executeComposerSubmit() {
    const std::string clean = trimAscii(chat_input_);
    if (clean.empty()) {
        // Prazdny prompt -> tlacitko "Precetl jsem" / "I've read it": odesle VYHRADNE potvrzeni o precteni (0 bublin!).
        (void)service_->markRead(selected_conv_id_);
        ++read_receipts_sent_;
        last_read_confirm_conv_hex_ = hexOf(selected_conv_id_);
        chat_input_.clear();
        prev_chat_input_.clear();
        refreshSnapshots();
        status_line_     = tr("Potvrzeno přečtení (bez odeslání textové zprávy).",
                              "Read receipt sent (no text message bubble sent).");
        status_is_error_ = false;
        return;
    }

    const auto sent = service_->sendText(selected_conv_id_, clean);
    if (sent.ok()) {
        chat_input_.clear();
        prev_chat_input_.clear();
        last_read_confirm_conv_hex_.clear();
        refreshSnapshots();
        refreshActiveConversationHistory();
        status_line_     = tr("Zpráva podepsána a uložena do šifrovaného úložiště.",
                              "Message signed and stored in encrypted database.");
        status_is_error_ = false;
    } else {
        status_line_     = tr("Odeslání zprávy selhalo.", "Failed to send message.");
        status_is_error_ = true;
    }
}

void ChatGuiApp::drawTopHeaderAndGatewayBanner(ithaca::view::Ui& ui) {
    ui.brand("APChat");
    ui.sameLine(12.f);
    ui.alignTextToFrame();

    if (device_configured_ && !wizard_modal_open_) {
        // Global Visibility Strip: Online / Skryty (Invisible) / Sleep + nejblizsi aktivni budik!
        const char* vis_lbl = invisible_mode_
                                  ? tr("○ Skrytý", "○ Hidden")
                                  : (sleep_mode_ ? tr("☾ Režim spánku", "☾ Sleep mode")
                                                 : tr("● Online", "● Online"));
        if (ui.smallButton("global_visibility_btn", vis_lbl).clicked) {
            invisible_mode_ = !invisible_mode_;
            if (invisible_mode_) sleep_mode_ = false;
            (void)service_->setMyPresence(
                invisible_mode_ ? apchat::v2::PresenceStateV2::Unavailable
                                : apchat::v2::PresenceStateV2::Available,
                "");
            if (transport_ && transport_->hasDevice()) {
                (void)transport_->device().setInvisible(invisible_mode_);
            }
            persistUiSettings();
        }
        ui.sameLine(6.f);
        if (ui.smallButton("global_sleep_btn", sleep_mode_ ? tr("☾ Sleep: ZAP", "☾ Sleep: ON")
                                                           : tr("☾ Sleep", "☾ Sleep")).clicked) {
            sleep_mode_ = !sleep_mode_;
            if (sleep_mode_) invisible_mode_ = false;
            (void)service_->setMyPresence(
                sleep_mode_ ? apchat::v2::PresenceStateV2::Sleep
                            : apchat::v2::PresenceStateV2::Available,
                "");
            if (transport_ && transport_->hasDevice()) {
                (void)transport_->device().setInvisible(false);
            }
            persistUiSettings();
        }

        if (auto next_rem = service_->nextActiveReminder(std::nullopt); next_rem.has_value()) {
            ui.sameLine(8.f);
            const std::string alarm_chip =
                (next_rem->state == apchat::v2::ReminderState::Ringing ? "⏰! " : "⏰ ") +
                formatClockHm(next_rem->fire_at_ms);
            if (ui.smallButton("global_alarm_chip", alarm_chip.c_str()).clicked) {
                pad_scope_         = 0;
                selected_alarm_id_ = next_rem->reminder_id;
                main_tab_          = static_cast<int>(ChatMainTab::Scratchpads);
                refreshSnapshots();
            }
        }
    } else {
        ui.textInk(ithaca::view::Ink::Label,
                   tr("Koncově šifrovaný komunikátor (E2EE v2)",
                      "End-to-End Encrypted Messenger (E2EE v2)"));
    }

    ui.sameLine(18.f);
    if (ui.smallButton("open_totp_helper_top", tr("TOTP trezor", "TOTP Vault")).clicked) {
        (void)launchTotpHelperWindow();
    }
    if (totp_helper_running_.load(std::memory_order_acquire)) {
        ui.sameLine(6.f);
        ui.lamp(totp_vault_unlocked_.load(std::memory_order_acquire)
                    ? tr("TOTP odemčen", "TOTP unlocked")
                    : tr("TOTP zamčen", "TOTP locked"),
                1.f,
                totp_vault_unlocked_.load(std::memory_order_acquire) ? ithaca::view::Ink::Sage
                                                                      : ithaca::view::Ink::Label);
    }

    if (bg_busy_.load(std::memory_order_acquire)) {
        ui.sameLine(12.f);
        std::string lbl;
        {
            std::lock_guard<std::mutex> lk(bg_mutex_);
            lbl = bg_busy_label_;
        }
        ui.textInk(ithaca::view::Ink::Aqua, lbl.c_str());
    }

    ui.spacing(4.f);

    // 6stavovy diagnosticky pruh brany (vcetne nezaviratelneho DangerLocked pri PinMismatchMitm!).
    const auto gw = effectiveGatewayState();
    const std::string host = extractGatewayHost(relay_input_);
    ithaca::view::DiagnosticKind kind = ithaca::view::DiagnosticKind::Info;
    ithaca::view::DiagnosticBannerOptions bopts;
    std::string msg;

    switch (gw) {
        case ithaca::ap::device::GatewayState::Unconfigured:
            kind        = ithaca::view::DiagnosticKind::Info;
            bopts.title = tr("Brána není nastavena", "Gateway is not configured");
            msg         = tr("Zadejte FQDN přístupového bodu AP v průvodci registrací nebo v Nastavení.",
                             "Enter the AP access point FQDN in the registration wizard or in Settings.");
            break;
        case ithaca::ap::device::GatewayState::Connecting:
            kind        = ithaca::view::DiagnosticKind::Info;
            bopts.title = tr("Navazování šifrovaného spojení s bránou", "Connecting to gateway");
            msg         = (lang_ == "en")
                              ? ("Verifying service key from DNS TXT _ap." + host + " over DoH and opening Noise IK…")
                              : ("Ověřuje se klíč služby z DNS TXT _ap." + host + " přes DoH a otevírá se Noise IK…");
            break;
        case ithaca::ap::device::GatewayState::ConnectedPrimary:
            kind        = ithaca::view::DiagnosticKind::Success;
            bopts.title = tr("Připojeno k primární bráně", "Connected to primary gateway");
            msg         = (lang_ == "en")
                              ? ("Encrypted E2EE channel active · service key from _ap." + host + " verified.")
                              : ("Šifrované spojení E2EE je aktivní · klíč z _ap." + host + " ověřen.");
            bopts.closable = true;
            break;
        case ithaca::ap::device::GatewayState::ConnectedSecondary:
            kind        = ithaca::view::DiagnosticKind::Warning;
            bopts.title = tr("Připojeno k záložní (sekundární) bráně", "Backup gateway active (failover)");
            msg         = tr("Primární brána neodpovídá; komunikace běží přes ověřený sekundární relay server.",
                             "Primary gateway unreachable; connected via verified secondary relay.");
            bopts.closable = true;
            break;
        case ithaca::ap::device::GatewayState::OfflineRetrying:
            kind        = ithaca::view::DiagnosticKind::Warning;
            bopts.title = tr("Offline — čekání na obnovu sítě", "Offline — retrying connection");
            msg         = tr("Odchozí zprávy čekají v šifrované frontě QoS a odešlou se po obnovení spojení.",
                             "Outgoing messages are queued in encrypted QoS storage and will send upon reconnect.");
            break;
        case ithaca::ap::device::GatewayState::PinMismatchMitm:
            kind               = ithaca::view::DiagnosticKind::DangerLocked;
            bopts.title        = tr("BEZPEČNOSTNÍ ZÁMEK: Neshoda klíče brány (možný útok MITM)!",
                                    "SECURITY LOCK: Gateway key mismatch (possible MITM attack)!");
            bopts.action_label = tr("Odpojit ihned", "Disconnect now");
            bopts.closable     = false;
            msg                = (lang_ == "en")
                                     ? ("Gateway " + host + " presented a foreign X25519 key mismatching _ap." + host + "! Connection blocked.")
                                     : ("Brána " + host + " předložila cizí klíč X25519 neodpovídající _ap." + host + "! Spojení zablokováno.");
            break;
    }

    const auto banner_res = ithaca::view::diagnosticBanner(ui, "gateway_banner", kind, msg.c_str(), bopts);
    if (banner_res.action_clicked && transport_) {
        transport_->disconnect();
    }
    ui.spacing(4.f);
}

void ChatGuiApp::drawRegistrationWizard(ithaca::view::Ui& ui, bool as_modal) {
    const std::string host     = extractGatewayHost(relay_input_);
    const std::string endpoint = normalizeGatewayEndpoint(relay_input_);
    const auto gw              = effectiveGatewayState();
    const bool is_mitm         = (gw == ithaca::ap::device::GatewayState::PinMismatchMitm);
    const bool is_connected    = (gw == ithaca::ap::device::GatewayState::ConnectedPrimary ||
                                  gw == ithaca::ap::device::GatewayState::ConnectedSecondary);
    const bool is_connecting   = (gw == ithaca::ap::device::GatewayState::Connecting);

    ui.eyebrow(as_modal ? tr("PRŮVODCE REGISTRACÍ ZAŘÍZENÍ (4 KROKY)", "DEVICE REGISTRATION WIZARD (4 STEPS)")
                        : tr("PRVNÍ SPUŠTĚNÍ APCHAT (4 KROKY)", "APCHAT FIRST-TIME SETUP (4 STEPS)"));
    if (as_modal) {
        ui.sameLine(24.f);
        if (ui.smallButton("wizard_close_btn", "✕").clicked) {
            wizard_modal_open_ = false;
            main_tab_          = static_cast<int>(ChatMainTab::Settings);
            return;
        }
    }

    const char* step_titles[4] = {
        tr("1. Přístupový bod AP", "1. AP Access Point"),
        tr("2. TOTP trezor & Účet", "2. TOTP Vault & Account"),
        tr("3. Registrace zařízení", "3. Device Registration"),
        tr("4. Hotovo", "4. Complete"),
    };
    (void)ithaca::view::stepHeader(ui, "first_run_steps", step_titles, 4, wizard_step_);
    ui.spacing(10.f);

    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;

    if (wizard_step_ == 0) {
        ui.text(tr("Přístupový bod protokolu AP (FQDN brány):",
                   "AP Protocol Access Point (Gateway FQDN):"));
        ithaca::view::InputTextOptions fqdn_opts;
        fqdn_opts.hint = "relay.example.test";
        ui.setNextWidth(420.f);
        (void)ui.inputText("wizard_fqdn", relay_input_, fqdn_opts);

        const std::string derived_hint =
            (lang_ == "en")
                ? ("Connection endpoint: " + endpoint + " · Automatic X25519 key lookup: _ap." + host + " (DoH)")
                : ("Spojení: " + endpoint + " · Automatické vyčtení X25519 klíče: _ap." + host + " (DoH)");
        ui.hint(derived_hint.c_str());
        ui.spacing(4.f);

        // Sbalitelna sekce ▸ Pokrocile… / ▸ Advanced…
        const char* adv_lbl = wizard_adv_open_ ? tr("▾ Pokročilé", "▾ Advanced")
                                               : tr("▸ Pokročilé…", "▸ Advanced…");
        if (ui.smallButton("wizard_adv_toggle", adv_lbl).clicked) {
            wizard_adv_open_ = !wizard_adv_open_;
        }
        if (wizard_adv_open_) {
            ui.spacing(4.f);
            ui.hint(tr("Vlastní 64-hex X25519 pin vyplňte pouze u interní/testovací brány bez veřejného DNS TXT záznamu.",
                       "Fill in a custom 64-hex X25519 pin only for an internal/test gateway without public DNS TXT."));
            ithaca::view::InputTextOptions pin_opts;
            pin_opts.hint = tr("Vlastní X25519 pin brány (64 hex — volitelné)", "Custom X25519 pin (64 hex — optional)");
            ui.setNextWidth(460.f);
            (void)ui.inputText("wizard_manual_pin", manual_pin_input_, pin_opts);

            ithaca::view::InputTextOptions sec_opts;
            sec_opts.hint = tr("Sekundární failover FQDN brány (volitelné)", "Secondary failover FQDN (optional)");
            ui.setNextWidth(420.f);
            (void)ui.inputText("wizard_secondary_fqdn", secondary_relay_input_, sec_opts);
        }

        ui.spacing(8.f);
        if (ui.button("wizard_verify_connect_btn", tr("Ověřit _ap.DNS TXT a připojit", "Verify _ap.DNS TXT & Connect")).clicked) {
            const std::string clean_pin = trimAscii(manual_pin_input_);
            std::optional<ithaca::crypto::X25519PublicKey> pin_opt;
            if (!clean_pin.empty()) {
                pin_opt = parseOptionalX25519Pin(clean_pin);
                if (!pin_opt.has_value()) {
                    status_line_     = tr("Vlastní X25519 pin musí obsahovat přesně 64 hex znaků.",
                                          "Custom X25519 pin must be exactly 64 hex characters.");
                    status_is_error_ = true;
                }
            }
            if (clean_pin.empty() || pin_opt.has_value()) {
                std::optional<ithaca::ap::transport::RelayEndpoint> sec_ep;
                if (!trimAscii(secondary_relay_input_).empty()) {
                    ithaca::ap::transport::RelayEndpoint ep;
                    ep.host = trimAscii(secondary_relay_input_);
                    sec_ep  = std::move(ep);
                }
                if (transport_) {
                    (void)transport_->configureGateway(trimAscii(relay_input_), pin_opt, sec_ep);
                    if (!config_.no_connect) {
                        (void)transport_->connect();
                    }
                }
            }
        }

        ui.spacing(8.f);
        ui.separatorText(tr("Průběh ověření a připojení", "Verification & Connection Progress"));

        // Prosty stavovy text podle Varianty 2
        if (is_mitm) {
            ui.textInk(ithaca::view::Ink::Error,
                       tr("Stav: není připojeno — důvod: MITM neshoda klíče s DNS TXT",
                          "Status: not connected — reason: MITM key mismatch with DNS TXT"));
        } else if (is_connected) {
            ui.textInk(ithaca::view::Ink::Sage,
                       tr("Stav: vše ověřeno a připojeno",
                          "Status: all verified and connected"));
        } else if (is_connecting) {
            ui.textInk(ithaca::view::Ink::Aqua,
                       tr("Stav: probíhá ověřování…",
                          "Status: verifying…"));
        } else {
            ui.textInk(ithaca::view::Ink::Label,
                       tr("Stav: připraveno k ověření DNS TXT přes DoH",
                          "Status: ready for DNS TXT verification over DoH"));
        }

        // 5-krokovy seznam prubehu DNS TXT overeni
        const bool has_manual_pin = !trimAscii(manual_pin_input_).empty();
        const std::string s3_cs = has_manual_pin
                                      ? "3. Kontrola vlastního X25519 pinu (Pokročilé)"
                                      : ("3. Nezávislé ověření klíče v DNS TXT (_ap." + host + " přes DoH)");
        const std::string s3_en = has_manual_pin
                                      ? "3. Verify custom X25519 pin (Advanced)"
                                      : ("3. Independent DNS TXT key check (_ap." + host + " over DoH)");
        const char* steps_cs[5] = {
            "1. Ověření adresy přístupového bodu AP",
            "2. Načtení klíče a kompatibility brány (HTTPS /ap/v1/compat)",
            s3_cs.c_str(),
            "4. Připnutí ověřeného klíče X25519 do profilu (Zero-TOFU)",
            "5. Navázání šifrovaného řídicího kanálu Noise IK",
        };
        const char* steps_en[5] = {
            "1. Verify AP access point address",
            "2. Fetch gateway key & compatibility (HTTPS /ap/v1/compat)",
            s3_en.c_str(),
            "4. Pin verified X25519 key to profile (Zero-TOFU)",
            "5. Establish encrypted Noise IK control channel",
        };
        for (int i = 0; i < 5; ++i) {
            const char* icon = "○ ";
            ithaca::view::Ink ink = ithaca::view::Ink::Label;
            if (is_connected) {
                icon = "✓ ";
                ink  = ithaca::view::Ink::Sage;
            } else if (is_mitm) {
                if (i < 2) { icon = "✓ "; ink = ithaca::view::Ink::Sage; }
                else if (i < 4) { icon = "✗ "; ink = ithaca::view::Ink::Error; }
                else { icon = "— "; ink = ithaca::view::Ink::Hint; }
            } else if (is_connecting) {
                if (i < 2) { icon = "✓ "; ink = ithaca::view::Ink::Sage; }
                else if (i == 2) { icon = "⚙ "; ink = ithaca::view::Ink::Aqua; }
            } else if (!trimAscii(relay_input_).empty() && i == 0) {
                icon = "✓ ";
                ink  = ithaca::view::Ink::Sage;
            }
            const std::string line = std::string(icon) + ((lang_ == "en") ? steps_en[i] : steps_cs[i]);
            ui.textInk(ink, line.c_str());
        }

        ui.spacing(10.f);
        ui.beginDisabled(is_mitm || trimAscii(relay_input_).empty());
        if (ui.button("wizard_step1_next", tr("Další →", "Next →"), primary_btn).clicked) {
            enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});
            wizard_step_ = 1;
        }
        ui.endDisabled();
    } else if (wizard_step_ == 1) {
        // Krok 2: Izolovany TOTP trezor + Ucet uzivatele (R1 vs R2), odemyka Krok 3 az po priprave!
        const bool vault_init     = totp_vault_initialized_.load(std::memory_order_acquire);
        const bool vault_unlocked = totp_vault_unlocked_.load(std::memory_order_acquire);

        ui.separatorText(tr("A. Izolovaný TOTP trezor v zařízení (apchat-totp-helper)",
                            "A. Isolated On-Device TOTP Vault (apchat-totp-helper)"));
        ui.textWrapped(tr(
            "Každý účet na bráně AP je chráněn kódem TOTP. Založte nebo odemkněte šifrovaný TOTP trezor — "
            "uloží se do něj klíč brány, aby se v dalším kroku 6místný kód bezpečně doplnil bez přepisování.",
            "Every AP gateway account is protected by TOTP. Create or unlock the isolated TOTP vault — "
            "the gateway key is stored inside it so the 6-digit code can be auto-filled in the next step."));

        if (vault_unlocked) {
            ui.textInk(ithaca::view::Ink::Sage,
                       tr("✓ TOTP trezor je založen a odemčen", "✓ TOTP vault is initialized and unlocked"));
        } else if (vault_init) {
            ui.textInk(ithaca::view::Ink::Warn,
                       tr("TOTP trezor existuje, ale je uzamčen — odemkněte jej PINem",
                          "TOTP vault exists, currently locked — unlock it with your PIN"));
        } else {
            ui.textInk(ithaca::view::Ink::Warn,
                       tr("TOTP trezor zatím není založen — vyžadováno",
                          "TOTP vault not initialized yet — required"));
        }

        if (ui.button("wizard_open_totp_btn",
                      vault_unlocked ? tr("Otevřít TOTP trezor", "Open TOTP Vault")
                                     : tr("Založit / odemknout TOTP trezor", "Create / Unlock TOTP Vault"),
                      primary_btn)
                .clicked) {
            (void)launchTotpHelperWindow();
        }
        ui.sameLine();
        if (ui.button("wizard_refresh_totp_btn", tr("Ověřit stav trezoru", "Check Vault Status")).clicked) {
            enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});
        }

        ui.spacing(10.f);
        const std::string q_hdr =
            (lang_ == "en") ? ("B. Do you already have an account on " + host + "?")
                            : ("B. Máte již registraci účtu na bráně " + host + "?");
        ui.separatorText(q_hdr.c_str());

        const char* acc_modes[2] = {
            tr("Nemám registraci (nový účet)", "New registration"),
            tr("Již mám registraci", "I already have an account"),
        };
        if (ui.segmented("wizard_account_mode", acc_modes, 2, wizard_account_mode_).changed) {
            wizard_account_verified_ = false;
        }

        ui.spacing(6.f);
        ithaca::view::InputTextOptions email_opts;
        email_opts.hint = "uzivatel@example.test";
        ui.setNextWidth(380.f);
        if (ui.inputText("wizard_email", account_email_input_, email_opts).changed) {
            wizard_account_verified_ = false;
        }

        if (wizard_account_mode_ == 0) {
            if (!registration_code_shown_.empty()) {
                const std::string cmsg =
                    std::string(tr("Kontrolní kód e-mailu: ", "Email verification code: ")) + registration_code_shown_;
                ui.textFont(ithaca::view::Font::Mono, cmsg.c_str(), ithaca::view::Ink::Aqua);
            }
            if (ui.button("wizard_r1_register_btn",
                          tr("Registrovat účet na bráně", "Register Account on Gateway"),
                          primary_btn)
                    .clicked) {
                if (transport_ && transport_->hasDevice()) {
                    auto& dev = transport_->device();
                    (void)dev.setSetting("relay", trimAscii(relay_input_));
                    if (!config_.no_connect) (void)transport_->connect();
                    if (dev.registerAccount(trimAscii(account_email_input_)).ok()) {
                        wizard_account_verified_ = true;
                        status_line_ = tr("Žádost o registraci odeslána — uložte TOTP klíč brány do trezoru.",
                                          "Registration started — save your gateway TOTP key to the vault.");
                        status_is_error_ = false;
                    } else {
                        status_line_     = tr("Spuštění registrace účtu selhalo.", "Account registration request failed.");
                        status_is_error_ = true;
                    }
                }
            }
            ui.spacing(6.f);
            ithaca::view::InputTextOptions sec_opts;
            sec_opts.password = true;
            sec_opts.hint     = tr("TOTP klíč brány (Base32 nebo otpauth:// pro uložení do trezoru)",
                                   "Gateway TOTP secret (Base32 or otpauth:// to save in vault)");
            ui.setNextWidth(420.f);
            (void)ui.inputText("wizard_r1_totp_secret", existing_totp_secret_input_, sec_opts);
            ui.sameLine();
            if (ui.button("wizard_r1_store_totp", tr("Uložit do TOTP trezoru", "Save to TOTP Vault")).clicked) {
                TotpIpcRequest sreq;
                sreq.cmd     = "store_gateway_totp";
                sreq.host    = host;
                sreq.account = trimAscii(account_email_input_);
                const std::string raw = trimAscii(existing_totp_secret_input_.empty()
                                                      ? gateway_totp_uri_received_
                                                      : existing_totp_secret_input_);
                if (raw.rfind("otpauth://", 0) == 0) sreq.otpauth_uri = raw;
                else sreq.secret = raw;
                wipeString(existing_totp_secret_input_);
                enqueueTotpIpc(std::move(sreq));
                wizard_account_verified_ = true;
            }
        } else {
            ithaca::view::InputTextOptions sec_opts;
            sec_opts.password = true;
            sec_opts.hint     = tr("Existující TOTP klíč Base32 pro bránu (volitelné, pokud již v trezoru je)",
                                   "Existing Base32 TOTP secret for gateway (optional if already in vault)");
            ui.setNextWidth(420.f);
            (void)ui.inputText("wizard_r2_totp_secret", existing_totp_secret_input_, sec_opts);

            if (ui.button("wizard_r2_verify_btn",
                          tr("Uložit TOTP do trezoru a požádat o připojení zařízení",
                             "Save TOTP to Vault & Request Device Pairing"),
                          primary_btn)
                    .clicked) {
                if (!trimAscii(existing_totp_secret_input_).empty()) {
                    TotpIpcRequest sreq;
                    sreq.cmd     = "store_gateway_totp";
                    sreq.host    = host;
                    sreq.account = trimAscii(account_email_input_);
                    const std::string raw = trimAscii(existing_totp_secret_input_);
                    if (raw.rfind("otpauth://", 0) == 0) sreq.otpauth_uri = raw;
                    else sreq.secret = raw;
                    wipeString(existing_totp_secret_input_);
                    enqueueTotpIpc(std::move(sreq));
                }
                if (transport_ && transport_->hasDevice()) {
                    auto& dev = transport_->device();
                    (void)dev.setSetting("relay", trimAscii(relay_input_));
                    if (!config_.no_connect) (void)transport_->connect();
                    (void)dev.requestDeviceAdd(trimAscii(account_email_input_));
                }
                wizard_account_verified_ = true;
            }
        }

        const bool step3_ready = (vault_init || vault_unlocked) &&
                                 !trimAscii(account_email_input_).empty() &&
                                 wizard_account_verified_;
        if (!step3_ready) {
            ui.spacing(4.f);
            ui.hint(tr("Krok 3 (Registrace zařízení) se odemkne po založení TOTP trezoru a potvrzení účtu.",
                       "Step 3 (Device Registration) unlocks once TOTP vault is initialized and account is verified."));
        }

        ui.spacing(10.f);
        if (ui.button("wizard_step2_back", tr("← Zpět", "← Back")).clicked) {
            wizard_step_ = 0;
        }
        ui.sameLine();
        ui.beginDisabled(!step3_ready);
        if (ui.button("wizard_step2_next", tr("Registrovat zařízení →", "Register Device →"), primary_btn).clicked) {
            wizard_step_ = 2;
        }
        ui.endDisabled();
    } else if (wizard_step_ == 2) {
        // Krok 3: Registrace tohoto zarizeni + Hardware Enclave storeKind() + Automaticky doplnit z TOTP trezoru!
        const std::string verified_line =
            std::string("✓ ") + tr("Účet: ", "Account: ") + trimAscii(account_email_input_) + " · " + host;
        ui.textInk(ithaca::view::Ink::Sage, verified_line.c_str());
        ui.spacing(6.f);

        ui.text(tr("Název tohoto zařízení:", "This Device Name:"));
        ithaca::view::InputTextOptions name_opts;
        name_opts.hint = tr("Název počítače", "Computer name");
        ui.setNextWidth(360.f);
        (void)ui.inputText("wizard_device_name", device_name_input_, name_opts);

        ui.spacing(6.f);
        const std::string enc_line =
            std::string(tr("Hardwarová enkláva P-256 připravena: ECDSA P-256 + ECDH P-256 (",
                           "Hardware Enclave P-256 Ready: ECDSA P-256 + ECDH P-256 (")) +
            enclave_store_kind_ + ")";
        ui.textInk(ithaca::view::Ink::Aqua, enc_line.c_str());

        ui.spacing(6.f);
        ui.text(tr("Jednorázový 6místný TOTP kód brány:", "One-Time 6-Digit Gateway TOTP Code:"));
        ithaca::view::InputTextOptions code_opts;
        code_opts.hint = "482910";
        ui.setNextWidth(220.f);
        (void)ui.inputText("wizard_totp_code", totp_code_input_, code_opts);
        ui.sameLine();
        if (ui.button("wiz_autofill_totp_btn",
                      tr("Automaticky doplnit z TOTP trezoru.", "Auto-fill from TOTP vault."))
                .clicked) {
            TotpIpcRequest areq;
            areq.cmd     = "autofill_code";
            areq.host    = host;
            areq.account = trimAscii(account_email_input_);
            enqueueTotpIpc(std::move(areq));
        }

        if (transport_ && transport_->hasDevice()) {
            const auto st = transport_->device().status();
            if (st.pairing_code.has_value()) {
                ui.spacing(8.f);
                const std::string pcode = ithaca::ap::secure::fingerprintDisplay(*st.pairing_code);
                ui.eyebrow(tr("PÁROVACÍ KÓD (POROVNEJTE NA OBOU ZAŘÍZENÍCH)",
                              "PAIRING CODE (COMPARE ON BOTH DEVICES)"));
                ui.textFont(ithaca::view::Font::Mono, pcode.c_str(), ithaca::view::Ink::Aqua);
                if (ui.button("wizard_confirm_pairing_btn",
                              tr("Kód souhlasí — potvrdit párování", "Code matches — confirm pairing"),
                              primary_btn)
                        .clicked) {
                    (void)transport_->device().confirmPairingCode();
                }
                ui.sameLine();
                ithaca::view::ButtonStyle cancel_style;
                cancel_style.ink = ithaca::view::Ink::Coral;
                if (ui.button("wizard_discard_pairing_btn",
                              tr("Kód nesouhlasí — zrušit", "Code mismatch — cancel"),
                              cancel_style)
                        .clicked) {
                    (void)transport_->device().discardDeviceAdd();
                }
            }
        }

        ui.spacing(10.f);
        if (ui.button("wizard_step3_back", tr("← Zpět", "← Back")).clicked) {
            wizard_step_ = 1;
        }
        ui.sameLine();
        if (ui.button("wizard_step3_submit", tr("Registrovat zařízení ✓", "Register Device ✓"), primary_btn).clicked) {
            std::string digits;
            for (char c : totp_code_input_) {
                if (c >= '0' && c <= '9') digits.push_back(c);
            }
            wipeString(totp_code_input_);
            if (digits.size() != 6) {
                wipeString(digits);
                status_line_     = tr("Zadejte nebo doplňte platný 6místný TOTP kód z trezoru.",
                                      "Enter or auto-fill a valid 6-digit TOTP code from the vault.");
                status_is_error_ = true;
            } else {
                if (transport_ && transport_->hasDevice()) {
                    auto& dev = transport_->device();
                    if (!trimAscii(device_name_input_).empty() &&
                        dev.status().registration == ithaca::ap::profile::RegistrationState::Unregistered) {
                        (void)dev.setSetting("name", trimAscii(device_name_input_));
                    }
                    const ithaca::Status st = (wizard_account_mode_ == 0)
                                                  ? dev.completeRegistration(digits)
                                                  : dev.confirmDeviceAdd(digits);
                    wipeString(digits);
                    if (st.ok() || config_.no_connect) {
                        wizard_step_ = 3;
                    } else {
                        status_line_     = tr("Potvrzení TOTP kódu na bráně selhalo.",
                                              "Gateway TOTP verification failed.");
                        status_is_error_ = true;
                    }
                } else {
                    wipeString(digits);
                    wizard_step_ = 3;
                }
            }
        }
    } else {
        // Krok 4: Hotovo — souhrn + kopirovatelne 64-hex device_id
        const std::string dev_id_hex = hexOf(service_->deviceId());
        const std::string summary =
            "✓ " + trimAscii(device_name_input_) + " · " + trimAscii(account_email_input_) + " (_ap." + host + ")";
        ui.textInk(ithaca::view::Ink::Sage, summary.c_str());
        ui.textWrapped(tr("Klíče ECDSA/ECDH P-256 jsou uloženy v hardwarové/systémové enklávě. "
                          "Veškerá další správa brány i zařízení je dostupná v Nastavení.",
                          "ECDSA/ECDH P-256 keys are stored in the hardware/OS enclave. "
                          "All further gateway and device settings are available in Settings."));
        ui.spacing(6.f);
        ui.eyebrow(tr("ID ZAŘÍZENÍ (SHA-256 · 64 HEX)", "DEVICE ID (SHA-256 · 64 HEX)"));
        ui.textFont(ithaca::view::Font::Mono, dev_id_hex.c_str(), ithaca::view::Ink::Aqua);
        ui.sameLine();
        if (ui.smallButton("wizard_copy_device_id", tr("Kopírovat", "Copy")).clicked) {
            services_.setClipboardText(dev_id_hex);
            status_line_     = tr("ID zařízení (64-hex) zkopírováno do schránky.",
                                  "Device ID (64-hex) copied to clipboard.");
            status_is_error_ = false;
        }

        ui.spacing(12.f);
        if (ui.button("wizard_step4_back", tr("← Zpět", "← Back")).clicked) {
            wizard_step_ = 2;
        }
        ui.sameLine();
        const char* finish_lbl = as_modal
                                     ? tr("Dokončit a zpět do Nastavení", "Finish & Return to Settings")
                                     : tr("Dokončit a otevřít APChat ✓", "Finish & Open APChat ✓");
        if (ui.button("wizard_finish_btn", finish_lbl, primary_btn).clicked) {
            device_configured_ = true;
            if (as_modal) {
                wizard_modal_open_ = false;
                main_tab_          = static_cast<int>(ChatMainTab::Settings);
            } else {
                main_tab_ = static_cast<int>(ChatMainTab::Chats);
            }
        }
    }

    if (!pending_approvals_.empty()) {
        ui.spacing(12.f);
        ui.separatorText(tr("Příchozí žádosti o připojení nového zařízení",
                            "Pending Device Pairing Requests"));
        for (size_t i = 0; i < pending_approvals_.size(); ++i) {
            ui.pushId(static_cast<int>(i));
            const auto& req = pending_approvals_[i];
            const std::string label = std::string(tr("Zařízení: ", "Device: ")) + req.device_name;
            ui.text(label.c_str());
            ui.textFont(ithaca::view::Font::Mono, req.pairing_code_formatted.c_str(), ithaca::view::Ink::Aqua);
            if (ui.button("approve_pair", tr("Schválit zařízení", "Approve device"), primary_btn).clicked && transport_) {
                (void)transport_->device().approveDeviceAdd(req.pairing_id);
                pending_approvals_.erase(pending_approvals_.begin() + static_cast<std::ptrdiff_t>(i));
                ui.popId();
                break;
            }
            ui.sameLine();
            ithaca::view::ButtonStyle rej_style;
            rej_style.ink = ithaca::view::Ink::Coral;
            if (ui.button("reject_pair", tr("Zamítnout", "Reject"), rej_style).clicked && transport_) {
                (void)transport_->device().rejectDeviceAdd(req.pairing_id);
                pending_approvals_.erase(pending_approvals_.begin() + static_cast<std::ptrdiff_t>(i));
                ui.popId();
                break;
            }
            ui.popId();
        }
    }
}

void ChatGuiApp::drawChatsTab(ithaca::view::Ui& ui) {
    const ithaca::view::Vec avail  = ui.available();
    const ithaca::view::Vec origin = ui.cursorPos();
    const float left_w  = std::clamp(avail.x * 0.29f, 230.f, 340.f);
    const float gap     = 12.f;
    const float right_w = std::max(260.f, avail.x - left_w - gap);
    const float body_h  = std::max(220.f, avail.y - 6.f);

    ithaca::view::PanelStyle pane_style;
    pane_style.border   = true;
    pane_style.padding  = 10.f;
    pane_style.scroll_y = true;

    // Levy panel: hledani, filtry Vse / Neprectene / Skupiny, seznam konverzaci a Pisu sam sobe
    if (ui.beginPanel("conv_list_panel", {origin.x, origin.y, left_w, body_h}, pane_style)) {
        ithaca::view::InputTextOptions search_opts;
        search_opts.hint = tr("Hledat v chatech…", "Search chats…");
        ui.setNextWidth(left_w - 24.f);
        (void)ui.inputText("chat_search", chat_search_input_, search_opts);

        const char* filters[3] = {
            tr("Vše", "All"),
            tr("Nepřečtené", "Unread"),
            tr("Skupiny", "Groups"),
        };
        (void)ui.segmented("chat_filter_pills", filters, 3, chat_filter_mode_);
        ui.spacing(6.f);

        const std::string needle = toLowerAscii(trimAscii(chat_search_input_));
        for (size_t i = 0; i < conversations_.size(); ++i) {
            const auto& conv = conversations_[i];
            if (chat_filter_mode_ == 1 && conv.unread_count == 0) continue;
            if (chat_filter_mode_ == 2 && conv.kind != apchat::v2::ConversationKindV2::Group) continue;

            std::string title = conv.title;
            if (title.empty()) {
                title = (conv.conv_id == self_notes_conv_id_)
                            ? tr("Píšu sám sobě", "Note to self")
                            : hexOf(conv.conv_id).substr(0, 16);
            }
            if (!needle.empty() && toLowerAscii(title).find(needle) == std::string::npos) continue;

            ui.pushId(static_cast<int>(i));
            const std::string badge = conv.unread_count > 0 ? std::to_string(conv.unread_count) : std::string();
            ithaca::view::ItemRow row;
            row.title    = title.c_str();
            row.badge    = badge.empty() ? nullptr : badge.c_str();
            row.selected = (conv.conv_id == selected_conv_id_);
            if (ui.itemRow("conv_item", row).clicked) {
                selected_conv_id_ = conv.conv_id;
                refreshSnapshots();
                refreshActiveConversationHistory();
            }
            ui.popId();
        }

        ui.spacing(8.f);
        if (ui.button("note_to_self_quick_btn", tr("Píšu sám sobě", "Note to self")).clicked) {
            selected_conv_id_ = self_notes_conv_id_;
            pad_scope_        = 0;
            refreshSnapshots();
            refreshActiveConversationHistory();
        }
        ui.endPanel();
    }

    // Pravy panel: E2EE konverzace (0 VoIP tlacitek H-05!) + 2-radkovy rostouci composer
    ithaca::view::PanelStyle chat_style;
    chat_style.border  = true;
    chat_style.padding = 10.f;
    if (ui.beginPanel("chat_view_panel", {origin.x + left_w + gap, origin.y, right_w, body_h}, chat_style)) {
        std::string active_title = tr("Píšu sám sobě", "Note to self");
        uint64_t active_unread   = 0;
        for (const auto& c : conversations_) {
            if (c.conv_id == selected_conv_id_) {
                if (!c.title.empty()) active_title = c.title;
                active_unread = c.unread_count;
                break;
            }
        }
        ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Body, 1.05f, ithaca::view::FontWeight::Bold),
                    active_title.c_str(), ithaca::view::Ink::Text);
        ui.sameLine(16.f);
        if (ui.smallButton("open_conv_scratchpad_btn", tr("Scratch-pad", "Scratchpad")).clicked) {
            pad_scope_ = (selected_conv_id_ == self_notes_conv_id_) ? 0 : 1;
            main_tab_  = static_cast<int>(ChatMainTab::Scratchpads);
            refreshSnapshots();
        }
        ui.separator();

        // Volitelny vysuvny formular Prilohy (MediaGuard M-51) nebo Budiku
        float extra_drawer_h = 0.f;
        if (attachment_panel_open_) extra_drawer_h += 76.f;
        if (alarm_panel_open_) extra_drawer_h += 92.f;

        // Vypocet dynamicke vysky 1. radku 2-radkoveho rostouciho composeru (1 radek .. max 75 % oblasti zprav)
        size_t line_cnt = 1;
        for (char c : chat_input_) {
            if (c == '\n') ++line_cnt;
        }
        const float action_row_h   = 38.f;
        const float header_used_h  = 42.f + extra_drawer_h;
        const float base_avail_h   = std::max(140.f, body_h - header_used_h - action_row_h - 18.f);
        const float max_composer_h = std::max(56.f, base_avail_h * 0.75f);
        const float natural_comp_h = 26.f + static_cast<float>(line_cnt) * 20.f;
        const float composer_h     = std::clamp(natural_comp_h, 46.f, max_composer_h);
        const float msg_h          = std::max(70.f, base_avail_h - composer_h);

        if (ui.beginScroll("messages_scroll", {ui.cursorPos().x, ui.cursorPos().y, right_w - 24.f, msg_h})) {
            if (active_messages_.empty() && reminders_.empty()) {
                ui.hint(tr("Zatím žádné zprávy. 1× Enter vloží nový řádek, 2× Enter po sobě zprávu odešle.",
                           "No messages yet. 1x Enter inserts a newline; 2x consecutive Enters send the message."));
            }
            for (size_t mi = 0; mi < active_messages_.size(); ++mi) {
                const auto& m = active_messages_[mi];
                ui.pushId(static_cast<int>(mi));
                const std::string prefix =
                    (m.own ? std::string(tr("Já", "Me")) : std::string(tr("Protějšek", "Peer"))) +
                    " [" + formatClockHm(m.sent_at_ms) + " · #" + std::to_string(m.seq) + "]: ";
                ui.textInk(m.own ? ithaca::view::Ink::Aqua : ithaca::view::Ink::Sage, prefix.c_str());
                ui.sameLine();
                ui.textWrapped(m.text.c_str());
                if (m.has_blob) {
                    if (auto prog = service_->blobProgress(m.blob_id); prog.has_value() && prog->total_bytes > 0) {
                        const float frac = static_cast<float>(prog->bytes_done) /
                                           static_cast<float>(prog->total_bytes);
                        const std::string eta_lbl =
                            "ETA " + std::to_string((prog->eta_ms + 999ull) / 1000ull) + " s";
                        ui.progressBar(frac, eta_lbl.c_str(), 240.f);
                    }
                }
                ui.popId();
            }

            // Karty budiku / pripominek v konverzaci
            const uint64_t now_ms = currentUnixMs();
            for (size_t ri = 0; ri < reminders_.size(); ++ri) {
                const auto& r = reminders_[ri];
                ui.pushId(10000 + static_cast<int>(ri));
                const std::string rem_line =
                    "⏰ " + formatClockHm(r.fire_at_ms) + " (" +
                    formatRelativeCountdown(r.fire_at_ms, now_ms, lang_ == "en") + ") — " + r.text +
                    " [" + apchat::v2::reminderStateName(r.state) + "]";
                ui.textInk(r.state == apchat::v2::ReminderState::Ringing ? ithaca::view::Ink::Error
                                                                          : ithaca::view::Ink::Aqua,
                           rem_line.c_str());
                if (r.state == apchat::v2::ReminderState::Pending) {
                    ui.sameLine();
                    if (ui.smallButton("rem_accept", tr("Přijmout", "Accept")).clicked) {
                        (void)service_->applyReminderOp(selected_conv_id_, r.reminder_id,
                                                        apchat::v2::ReminderOp::Accept, now_ms);
                        refreshSnapshots();
                    }
                    ui.sameLine();
                    if (ui.smallButton("rem_decline", tr("Odmítnout", "Decline")).clicked) {
                        (void)service_->applyReminderOp(selected_conv_id_, r.reminder_id,
                                                        apchat::v2::ReminderOp::Decline, now_ms);
                        refreshSnapshots();
                    }
                } else if (r.state == apchat::v2::ReminderState::Accepted ||
                           r.state == apchat::v2::ReminderState::Ringing) {
                    ui.sameLine();
                    if (ui.smallButton("rem_snooze", tr("Odložit +5 min", "Snooze +5m")).clicked) {
                        (void)service_->snoozeReminder(r.reminder_id, now_ms, 300000ull, selected_conv_id_);
                        refreshSnapshots();
                    }
                    ui.sameLine();
                    if (ui.smallButton("rem_ack", tr("Potvrdit / Mám to ✓", "Confirm / Got it ✓")).clicked) {
                        (void)service_->applyReminderOp(selected_conv_id_, r.reminder_id,
                                                        apchat::v2::ReminderOp::Ack, now_ms);
                        refreshSnapshots();
                    }
                }
                ui.popId();
            }

            if (last_read_confirm_conv_hex_ == hexOf(selected_conv_id_)) {
                ui.textInk(ithaca::view::Ink::Sage,
                           tr("✓ Potvrzeno přečtení (bez odeslání textu)",
                              "✓ Read confirmed (no text bubble sent)"));
            }
            ui.endScroll();
        }

        // Volitelny vysuvny radek pro Prilohu (MediaGuard EXIF strip & ISO-BMFF check, M-51)
        if (attachment_panel_open_) {
            ui.spacing(4.f);
            ithaca::view::InputTextOptions att_opts;
            att_opts.hint = tr("Cesta k obrázku nebo videu (JPEG/PNG/WebP/HEIC/MP4 — EXIF/GPS se ořeže)…",
                               "Path to image or video (JPEG/PNG/WebP/HEIC/MP4 — EXIF/GPS stripped)…");
            ui.setNextWidth(std::max(160.f, right_w - 280.f));
            (void)ui.inputText("attachment_file_path", attachment_path_input_, att_opts);
            ui.sameLine();
            if (ui.smallButton("browse_attachment_btn", tr("Vybrat…", "Browse…")).clicked) {
                std::vector<ithaca::view::FileFilter> filters = {
                    {tr("Obrázky a videa", "Images & Videos"), "jpg,jpeg,png,webp,heic,mp4,mov"},
                };
                attach_dialog_ticket_ = services_.dialogs().openFile(filters, config_.profile_dir, false);
            }
            ui.sameLine();
            ithaca::view::ButtonStyle att_send;
            att_send.primary = true;
            if (ui.smallButton("send_attachment_btn", tr("Očistit EXIF a odeslat", "Strip EXIF & Send")).clicked &&
                !trimAscii(attachment_path_input_).empty() && !bg_busy_.load(std::memory_order_acquire)) {
                const std::string file_path = trimAscii(attachment_path_input_);
                const std::string caption   = trimAscii(attachment_caption_input_);
                const auto target_conv      = selected_conv_id_;
                const bool en_msg           = (lang_ == "en");
                attachment_panel_open_      = false;
                attachment_path_input_.clear();
                attachment_caption_input_.clear();

                // M-37 + M-51: Cteni, MediaGuard EXIF/GPS strip & ISO-BMFF kontrola na pracovnim vlakne!
                enqueueBackgroundJob(
                    tr("Kontrola MediaGuard a šifrování přílohy…", "MediaGuard check & attachment encryption…"),
                    [this, file_path, caption, target_conv, en_msg]() -> std::pair<bool, std::string> {
                        auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), file_path, 64ull * 1024ull * 1024ull);
                        if (!raw.ok() || raw.value().empty()) {
                            return {false, en_msg ? "Cannot read attachment file." : "Soubor přílohy nelze načíst."};
                        }
                        const auto kind = apchat::v2::classifyMedia(raw.value());
                        if (!apchat::v2::isNativeMedia(kind)) {
                            return {false, en_msg ? "Rejected by MediaGuard: only verified images/videos allowed (no SVG/HTML)."
                                                  : "Odmítnuto MediaGuard: povoleny jsou jen ověřené obrázky a videa (žádné SVG/HTML)."};
                        }
                        std::vector<uint8_t> cleaned;
                        if (kind == apchat::v2::MediaKind::Jpeg) {
                            auto r = apchat::v2::stripJpegMetadata(raw.value());
                            if (!r.ok()) return {false, en_msg ? "Malformed JPEG file." : "Poškozený soubor JPEG."};
                            cleaned = std::move(r.value());
                        } else if (kind == apchat::v2::MediaKind::Png) {
                            auto r = apchat::v2::stripPngMetadata(raw.value());
                            if (!r.ok()) return {false, en_msg ? "Malformed PNG file." : "Poškozený soubor PNG."};
                            cleaned = std::move(r.value());
                        } else if (kind == apchat::v2::MediaKind::WebP) {
                            auto r = apchat::v2::stripWebpMetadata(raw.value());
                            if (!r.ok()) return {false, en_msg ? "Malformed WebP file." : "Poškozený soubor WebP."};
                            cleaned = std::move(r.value());
                        } else {
                            if (!apchat::v2::validateIsoBmffContainer(raw.value()).ok()) {
                                return {false, en_msg ? "Rejected by MediaGuard: ISO-BMFF container invalid or contains GPS/EXIF."
                                                      : "Odmítnuto MediaGuard: ISO-BMFF kontejner je neplatný nebo obsahuje GPS/EXIF."};
                            }
                            auto r = apchat::v2::stripIsoBmffMetadata(raw.value());
                            if (!r.ok()) return {false, en_msg ? "Rejected by MediaGuard (EXIF/GPS)." : "Odmítnuto MediaGuard (EXIF/GPS)."};
                            cleaned = std::move(r.value());
                        }
                        auto mime = apchat::v2::normalizeAndValidateMime(kind, "application/octet-stream");
                        if (!mime.ok()) {
                            return {false, en_msg ? "Unsupported media MIME." : "Nepodporovaný MIME typ média."};
                        }
                        const std::string fname = ithaca::util::u8str(ithaca::util::u8path(file_path).filename());
                        auto sent = service_->importAndSendAttachment(target_conv, cleaned, mime.value(), fname, caption);
                        if (!sent.ok()) {
                            return {false, en_msg ? "Encrypted attachment store failed." : "Uložení šifrované přílohy selhalo."};
                        }
                        return {true, en_msg ? ("Attachment encrypted (EXIF stripped): " + sent.value().blob.filename)
                                             : ("Příloha zašifrována (EXIF/GPS ořezáno): " + sent.value().blob.filename)};
                    });
            }
        }

        // Volitelny vysuvny radek pro Budik / Pripominku
        if (alarm_panel_open_) {
            ui.spacing(4.f);
            const char* rmodes[2] = {tr("Jen jednou", "Once"), tr("Opakovaně (Po–Ne)", "Repeating (Mon–Sun)")};
            (void)ui.segmented("rem_repeat_mode", rmodes, 2, reminder_repeat_mode_);
            ui.sameLine();
            ui.setNextWidth(170.f);
            (void)ui.sliderInt("reminder_mins", nullptr, reminder_minutes_ahead_, 1, 1440, "%d min");

            if (reminder_repeat_mode_ == 1) {
                static constexpr const char* kDaysCs[7] = {"Po", "Út", "St", "Čt", "Pá", "So", "Ne"};
                static constexpr const char* kDaysEn[7] = {"Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"};
                for (int d = 0; d < 7; ++d) {
                    if (d > 0) ui.sameLine(4.f);
                    const uint8_t bit = static_cast<uint8_t>(1u << d);
                    bool on           = (reminder_weekdays_mask_ & bit) != 0;
                    if (ui.checkbox(("wday_" + std::to_string(d)).c_str(),
                                    lang_ == "en" ? kDaysEn[d] : kDaysCs[d], on)
                            .changed) {
                        if (on) reminder_weekdays_mask_ |= bit;
                        else reminder_weekdays_mask_ &= static_cast<uint8_t>(~bit);
                    }
                }
            }

            ithaca::view::InputTextOptions rem_opts;
            rem_opts.hint = tr("Text připomínky / budíku…", "Reminder / alarm text…");
            ui.setNextWidth(std::max(160.f, right_w - 190.f));
            (void)ui.inputText("reminder_text", reminder_text_input_, rem_opts);
            ui.sameLine();
            ithaca::view::ButtonStyle set_btn;
            set_btn.primary = true;
            if (ui.smallButton("create_reminder_btn", tr("Nastavit budík", "Set Alarm")).clicked) {
                const std::string txt = trimAscii(reminder_text_input_).empty()
                                            ? std::string(tr("Časová připomínka", "Timed reminder"))
                                            : trimAscii(reminder_text_input_);
                const uint64_t now_ms  = currentUnixMs();
                const uint64_t fire_ms = now_ms + static_cast<uint64_t>(reminder_minutes_ahead_) * 60000ull;
                const uint8_t mask     = (reminder_repeat_mode_ == 1) ? reminder_weekdays_mask_ : 0;
                auto offered = service_->offerReminder(selected_conv_id_, fire_ms, txt, mask, std::nullopt, now_ms);
                if (offered.ok()) {
                    if (selected_conv_id_ == self_notes_conv_id_) {
                        (void)service_->applyReminderOp(selected_conv_id_, offered.value().reminder_id,
                                                        apchat::v2::ReminderOp::Accept, now_ms);
                    }
                    reminder_text_input_.clear();
                    alarm_panel_open_ = false;
                    refreshSnapshots();
                    status_line_     = tr("⏰ Budík byl uložen.", "⏰ Alarm scheduled.");
                    status_is_error_ = false;
                }
            }
        }

        // ---- 2-RADKOVY ROSTOUCI CHAT COMPOSER (Varianta 2) ----
        // 1. radek: plna sirka, vice-radkove pole (1x Enter = novy radek, 2x Enter po sobe = odeslat)
        ui.spacing(4.f);
        const std::string before_edit = chat_input_;
        const ithaca::view::Box comp_box{
            ui.cursorPos().x,
            ui.cursorPos().y,
            std::max(180.f, right_w - 24.f),
            composer_h,
        };
        ithaca::view::InputTextOptions comp_opts;
        comp_opts.hint = tr("Napiš zprávu… (1× Enter = nový řádek, 2× Enter = odeslat)",
                            "Write a message… (1x Enter = newline, 2x Enter = send)");
        const auto comp_res = ui.inputTextMultiline("chat_message_input", chat_input_, comp_box, comp_opts);
        if (comp_res.changed) {
            applyComposerEnterLogic(before_edit);
            prev_chat_input_ = chat_input_;
        }

        // 2. radek: plna sirka [Priloha] [Budik] [Precetl jsem / Odeslat zpravu]
        ui.spacing(4.f);
        const bool has_text = !trimAscii(chat_input_).empty();
        if (ui.button("attach_media_btn", tr("Příloha", "Attach")).clicked) {
            attachment_panel_open_ = !attachment_panel_open_;
            if (attachment_panel_open_) alarm_panel_open_ = false;
        }
        ui.sameLine(8.f);
        if (ui.button("open_alarm_btn", tr("Budík", "Alarm")).clicked) {
            alarm_panel_open_ = !alarm_panel_open_;
            if (alarm_panel_open_) attachment_panel_open_ = false;
        }
        ui.sameLine(8.f);
        ithaca::view::ButtonStyle send_style;
        send_style.primary = has_text || active_unread > 0;
        const char* action_lbl = has_text ? tr("Odeslat zprávu", "Send message")
                                          : tr("Přečetl jsem", "I've read it");
        if (ui.button("send_message_btn", action_lbl, send_style).clicked) {
            executeComposerSubmit();
        }

        ui.endPanel();
    }
    ui.setCursorPos({origin.x, origin.y + body_h});
}

void ChatGuiApp::drawContactsTab(ithaca::view::Ui& ui) {
    ui.eyebrow(tr("ADRESÁŘ KONTAKTŮ A KANONICKÉ QR POZVÁNKY (APCHAT://INVITE/V2/<41-ZN.>)",
                  "CONTACTS DIRECTORY & CANONICAL QR INVITES (APCHAT://INVITE/V2/<41-CHAR>)"));

    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;
    if (ui.button("toggle_qr_pairing_btn",
                  contact_qr_panel_open_ ? tr("Skrýt QR párování", "Hide QR Pairing")
                                         : tr("+ Přidat nový kontakt (QR pozvánka)", "+ Add New Contact (QR Invite)"),
                  primary_btn)
            .clicked) {
        contact_qr_panel_open_ = !contact_qr_panel_open_;
        if (!contact_qr_panel_open_) closeContactQrCamera();
    }

    if (contact_qr_panel_open_) {
        ui.spacing(8.f);
        ui.separatorText(tr("1. Vytvořit mou jednorázovou QR pozvánku", "1. Create My One-Time QR Invite"));
        ithaca::view::InputTextOptions name_opts;
        name_opts.hint = tr("Vaše jméno v pozvánce", "Your display name in invite");
        ui.setNextWidth(260.f);
        (void)ui.inputText("my_invite_name", my_invite_name_, name_opts);
        ui.sameLine();
        if (ui.button("create_invite_btn", tr("Vytvořit QR pozvánku", "Create QR Invite"), primary_btn).clicked) {
            auto created = transport_ ? transport_->createInvite(my_invite_name_)
                                      : service_->createInvite(my_invite_name_);
            if (!created.ok()) created = service_->createInvite(my_invite_name_);
            if (created.ok()) {
                created_invite_code_      = created.value().code;
                created_invite_uri_       = created.value().uri;
                created_invite_handle_    = created.value().handle;
                created_invite_box_a_hex_ = hexOf(created.value().box_a);
                status_line_     = tr("Kanonická pozvánka vytvořena — ukažte QR kód kontaktu.",
                                      "Canonical invite created — show the QR code to your contact.");
                status_is_error_ = false;
            } else {
                status_line_     = tr("Vytvoření pozvánky selhalo.", "Failed to create invite.");
                status_is_error_ = true;
            }
        }

        if (!created_invite_uri_.empty()) {
            ui.spacing(6.f);
            // C-03: Kanonicke URI apchat://invite/v2/<41-char-base32>
            ui.textFont(ithaca::view::Font::Mono, created_invite_uri_.c_str(), ithaca::view::Ink::Aqua);
            ui.sameLine();
            if (ui.smallButton("copy_invite_code", tr("Kopírovat URI (30 s)", "Copy URI (30 s)")).clicked) {
                services_.setSensitiveClipboardText(created_invite_uri_, 30000);
            }
            (void)ithaca::view::qrCodeWidget(ui, "invite_qr_canvas", created_invite_uri_, 196.f);

            ithaca::view::InputTextOptions boxb_opts;
            boxb_opts.hint = tr("Odpověď protějšku (box_b hex — při offline předání)",
                                "Peer response (box_b hex — for offline exchange)");
            ui.setNextWidth(360.f);
            (void)ui.inputText("peer_box_b_hex", peer_box_b_hex_input_, boxb_opts);
            ui.sameLine();
            if (ui.button("complete_invite_btn", tr("Dokončit pozvánku", "Complete Invite")).clicked &&
                created_invite_handle_.has_value()) {
                auto box_b = ithaca::ap::codec::fromHex(trimAscii(peer_box_b_hex_input_));
                wipeString(peer_box_b_hex_input_);
                auto done = box_b.ok()
                                ? (transport_ ? transport_->completeInvite(*created_invite_handle_, box_b.value())
                                              : service_->completeInvite(*created_invite_handle_, box_b.value()))
                                : service_->completeInvite(*created_invite_handle_);
                if (done.ok()) {
                    last_verified_safety_hex_       = hexOf(done.value().safety_code);
                    last_verified_safety_formatted_ = done.value().safety_code_formatted;
                    refreshSnapshots();
                    status_line_ = tr("Kontakt spárován (neověřený klíč) — níže potvrďte shodu 64-hex bezpečnostního kódu!",
                                      "Contact paired (unverified key) — confirm the 64-hex safety code match below!");
                    status_is_error_ = false;
                }
            }
        }

        ui.spacing(10.f);
        ui.separatorText(tr("2. Naskenovat QR kontaktu kamerou nebo vložit 41znakový token",
                            "2. Scan Contact QR via Camera or Paste 41-Character Token"));

        const bool cam_active = contact_camera_open_ || synthetic_contact_camera_open_;
        if (ui.button("scan_contact_qr_btn",
                      cam_active ? tr("Zavřít kameru", "Close Camera")
                                 : tr("Naskenovat QR kontaktu z kamery", "Scan Contact QR from Camera"))
                .clicked) {
            if (cam_active) closeContactQrCamera();
            else openContactQrCamera();
        }
        if (!contact_camera_fallback_.empty()) {
            ui.hint(contact_camera_fallback_.c_str());
        }
        if (cam_active) {
            if (contact_camera_tex_.valid()) {
                ui.image(contact_camera_tex_, {300.f, 225.f});
            } else {
                ui.hint(tr("Čekám na snímek z kamery…", "Waiting for camera frame…"));
            }
        }

        ithaca::view::InputTextOptions code_opts;
        code_opts.hint = tr("apchat://invite/v2/<41-zn.> nebo 41znakový Crockford Base32 kód",
                            "apchat://invite/v2/<41-char> or 41-char Crockford Base32 token");
        ui.setNextWidth(420.f);
        (void)ui.inputText("accept_invite_code", peer_invite_code_input_, code_opts);

        ithaca::view::InputTextOptions boxa_opts;
        boxa_opts.hint = tr("Balíček box_a (hex — automaticky z brány nebo ručně)",
                            "Package box_a (hex — fetched from gateway or manual)");
        ui.setNextWidth(420.f);
        (void)ui.inputText("accept_invite_box_a", peer_invite_box_a_hex_input_, boxa_opts);
        ui.sameLine();
        if (ui.button("accept_invite_btn", tr("Ověřit a přijmout pozvánku", "Verify & Accept Invite"), primary_btn).clicked) {
            std::vector<uint8_t> box_a_bytes;
            if (!trimAscii(peer_invite_box_a_hex_input_).empty()) {
                if (auto parsed_hex = ithaca::ap::codec::fromHex(trimAscii(peer_invite_box_a_hex_input_)); parsed_hex.ok()) {
                    box_a_bytes = std::move(parsed_hex.value());
                }
            }
            auto acc = transport_
                           ? transport_->acceptInvite(trimAscii(peer_invite_code_input_), box_a_bytes, my_invite_name_)
                           : service_->acceptInvite(trimAscii(peer_invite_code_input_), box_a_bytes, my_invite_name_);
            wipeString(peer_invite_code_input_);
            wipeString(peer_invite_box_a_hex_input_);
            if (acc.ok()) {
                last_verified_safety_hex_       = hexOf(acc.value().safety_code);
                last_verified_safety_formatted_ = acc.value().safety_code_formatted;
                services_.setClipboardText(hexOf(acc.value().box_b));
                refreshSnapshots();
                status_line_ = tr("Pozvánka přijata — porovnejte a explicitně potvrďte 64-hex bezpečnostní kód níže!",
                                  "Invite accepted — compare and explicitly confirm the 64-hex safety code below!");
                status_is_error_ = false;
            } else {
                status_line_     = tr("Ověření pozvánky selhalo (zkontrolujte URI/kód a spojení).",
                                      "Invite verification failed (check URI/token and connection).");
                status_is_error_ = true;
            }
        }
    }

    ui.spacing(12.f);
    ui.separatorText(tr("Adresář kontaktů a dvoufázové ověření bezpečnostního kódu (M-41)",
                        "Contact Directory & Two-Phase Safety Code Verification (M-41)"));
    const std::string my_fp_hex =
        std::string(tr("Váš otisk účtu (64-hex): ", "Your account fingerprint (64-hex): ")) +
        hexOf(service_->selfUserFp());
    ui.textFont(ithaca::view::Font::Mono, my_fp_hex.c_str(), ithaca::view::Ink::Label);

    ithaca::view::InputTextOptions csearch_opts;
    csearch_opts.hint = tr("Hledat v adresáři kontaktů…", "Search contacts directory…");
    ui.setNextWidth(340.f);
    (void)ui.inputText("contact_search", contact_search_input_, csearch_opts);
    ui.spacing(6.f);

    if (contacts_.empty()) {
        ui.hint(tr("Adresář je zatím prázdný. Přidejte kontakt pomocí kanonické QR pozvánky výše.",
                   "Directory is empty. Pair a contact using a canonical QR invite above."));
        return;
    }

    const std::string needle = toLowerAscii(trimAscii(contact_search_input_));
    for (size_t i = 0; i < contacts_.size(); ++i) {
        const auto& c = contacts_[i];
        if (!needle.empty() && toLowerAscii(c.display_name).find(needle) == std::string::npos &&
            toLowerAscii(c.email).find(needle) == std::string::npos) {
            continue;
        }
        ui.pushId(static_cast<int>(i));
        const auto sc          = apchat::v2::safetyCode(service_->selfUserFp(), c.user_fp);
        const std::string sc64 = hexOf(sc);
        const std::string sc_f = apchat::v2::formatSafetyCode(sc);

        ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Body, 1.f, ithaca::view::FontWeight::Bold),
                    c.display_name.c_str(), ithaca::view::Ink::Text);
        ui.sameLine(10.f);
        if (c.key_verified) {
            ui.textInk(ithaca::view::Ink::Sage, tr("[Klíč ověřen ✓]", "[Key verified ✓]"));
        } else {
            ui.textInk(ithaca::view::Ink::Warn,
                       tr("[NEOVĚŘENÝ KLÍČ — porovnejte 64-hex kód!]",
                          "[UNVERIFIED KEY — compare 64-hex safety code!]"));
        }
        if (c.blocked) {
            ui.sameLine(8.f);
            ui.textInk(ithaca::view::Ink::Error, tr("[Blokován]", "[Blocked]"));
        }

        // Akce kontaktu (0 VoIP tlacitek H-05!)
        ui.sameLine(14.f);
        if (ui.smallButton("open_contact_chat", tr("Napsat zprávu", "Send message")).clicked) {
            if (auto cid = apchat::v2::contactConversationIdV2(service_->selfUserFp(), c.user_fp); cid.ok()) {
                selected_conv_id_ = cid.value();
                main_tab_         = static_cast<int>(ChatMainTab::Chats);
                refreshActiveConversationHistory();
            }
        }
        ui.sameLine(6.f);
        if (ui.smallButton("copy_safety_64", tr("Kopírovat 64-hex", "Copy 64-hex")).clicked) {
            services_.setClipboardText(sc64);
        }
        if (!c.key_verified) {
            ui.sameLine(6.f);
            // M-41: Explicitni 2-fazove potvrzeni shody 64-hex safety_code!
            if (ui.smallButton("verify_safety_code_btn",
                               tr("Potvrdit shodu bezpečnostního kódu ✓",
                                  "Confirm Safety Code Match ✓"))
                    .clicked) {
                const ithaca::Status vst = service_->verifyContactSafetyCode(c.user_fp, sc64);
                if (vst.ok()) {
                    if (transport_) (void)transport_->syncContactPeers();
                    refreshSnapshots();
                    status_line_     = tr("Bezpečnostní kód kontaktu byl kryptograficky ověřen.",
                                          "Contact safety code verified.");
                    status_is_error_ = false;
                } else {
                    status_line_     = tr("Kontakt nelze ověřit bez kryptograficky podepsaného seznamu zařízení z pozvánky!",
                                          "Cannot verify contact without cryptographically signed device list from invite!");
                    status_is_error_ = true;
                }
            }
        }
        ui.sameLine(6.f);
        const bool is_vis = (c.visibility == apchat::v2::ContactVisibility::Visible);
        if (ui.smallButton("toggle_vis_btn",
                           is_vis ? tr("Viditelný", "Visible") : tr("Skrytý", "Hidden"))
                .clicked) {
            (void)service_->setContactVisibility(c.user_fp, !is_vis);
            refreshSnapshots();
        }
        ui.sameLine(6.f);
        if (ui.smallButton("toggle_block_btn", c.blocked ? tr("Odblokovat", "Unblock") : tr("Blokovat", "Block")).clicked) {
            (void)service_->blockContact(c.user_fp, !c.blocked);
            if (transport_) (void)transport_->syncContactPeers();
            refreshSnapshots();
        }
        ui.sameLine(6.f);
        if (ui.smallButton("remove_contact_btn", tr("Odebrat", "Remove")).clicked) {
            if (transport_) (void)transport_->removeContact(c.user_fp);
            else (void)service_->removeContact(c.user_fp);
            refreshSnapshots();
            ui.popId();
            break;
        }

        const std::string line64  = "Safety code (64-hex): " + sc64;
        const std::string linefmt = std::string(tr("Formátovaný kód:      ", "Formatted safety:     ")) + sc_f;
        ui.textFont(ithaca::view::Font::Mono, line64.c_str(), ithaca::view::Ink::Label);
        ui.textFont(ithaca::view::Font::Mono, linefmt.c_str(), ithaca::view::Ink::Aqua);
        ui.hairline();
        ui.popId();
    }
}

void ChatGuiApp::drawScratchpadsTab(ithaca::view::Ui& ui) {
    // Sjednocene rozlozeni pro Pisu sam sobe (Note to self) & Sdilene zapisniky + aktivni budiky
    const char* scopes[2] = {
        tr("Píšu sám sobě (poznámky a budíky)", "Note to self (notes & alarms)"),
        tr("Sdílené zápisníky (Scratch-pady)", "Shared Scratchpads"),
    };
    if (ui.segmented("pad_scope_switch", scopes, 2, pad_scope_).changed) {
        selected_alarm_id_.reset();
        refreshSnapshots();
    }
    ui.sameLine(12.f);
    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;
    if (ui.smallButton("new_pad_btn", tr("+ Nová poznámka", "+ New note")).clicked) {
        selected_alarm_id_.reset();
        (void)ithaca::crypto::randomBytes(active_pad_id_);
        pad_title_input_ = std::string(tr("Nová poznámka ", "New note ")) + std::to_string(scratchpads_.size() + 1);
        pad_body_input_.clear();
        const auto conv = (pad_scope_ == 0) ? self_notes_conv_id_ : selected_conv_id_;
        (void)service_->commitScratchpadWord(conv, active_pad_id_, pad_title_input_, "");
        refreshSnapshots();
    }
    if (pad_scope_ == 0) {
        ui.sameLine(6.f);
        if (ui.smallButton("new_self_alarm_btn", tr("⏰ + Nový budík", "⏰ + New alarm")).clicked) {
            const uint64_t now_ms  = currentUnixMs();
            const uint64_t fire_ms = now_ms + 15ull * 60000ull;
            auto offered = service_->offerReminder(
                self_notes_conv_id_, fire_ms, tr("Osobní připomínka", "Personal alarm"), 0, std::nullopt, now_ms);
            if (offered.ok()) {
                (void)service_->applyReminderOp(self_notes_conv_id_, offered.value().reminder_id,
                                                apchat::v2::ReminderOp::Accept, now_ms);
                selected_alarm_id_ = offered.value().reminder_id;
                refreshSnapshots();
            }
        }
    }
    ui.sameLine(6.f);
    if (ui.smallButton("toggle_pad_revisions_btn",
                       show_pad_revisions_ ? tr("Skrýt revize", "Hide revisions")
                                           : tr("Historie revizí", "Revision history"))
            .clicked) {
        show_pad_revisions_ = !show_pad_revisions_;
        refreshSnapshots();
    }
    ui.spacing(8.f);

    const ithaca::view::Vec avail  = ui.available();
    const ithaca::view::Vec origin = ui.cursorPos();
    const float left_w  = std::clamp(avail.x * 0.34f, 240.f, 360.f);
    const float gap     = 12.f;
    const float right_w = std::max(240.f, avail.x - left_w - gap);
    const float body_h  = std::max(220.f, avail.y - 6.f);

    ithaca::view::PanelStyle card_list_style;
    card_list_style.border   = true;
    card_list_style.radius   = 10.f;
    card_list_style.padding  = 10.f;
    card_list_style.scroll_y = true;

    const uint64_t now_ms = currentUnixMs();

    // Levy sloupec: sjednocene zaoblene karty poznamek, checklistu a aktivnich budiku (s odpoctem a progress barem!)
    if (ui.beginPanel("pads_cards_panel", {origin.x, origin.y, left_w, body_h}, card_list_style)) {
        ui.eyebrow(pad_scope_ == 0 ? tr("POZNÁMKY, CHECKLISTY A AKTIVNÍ BUDÍKY", "NOTES, CHECKLISTS & ACTIVE ALARMS")
                                   : tr("SDÍLENÉ ZÁPISNÍKY KONVERZACE", "SHARED CONVERSATION SCRATCHPADS"));

        for (size_t i = 0; i < scratchpads_.size(); ++i) {
            const auto& p = scratchpads_[i];
            ui.pushId(static_cast<int>(i));
            const bool is_checklist = (p.text.rfind("- ", 0) == 0) ||
                                      (toLowerAscii(p.title).find("list") != std::string::npos) ||
                                      (toLowerAscii(p.title).find("seznam") != std::string::npos);
            const std::string card_title = (is_checklist ? "☑ " : "✎ ") + p.title;
            const std::string badge      = "L#" + std::to_string(p.version.counter);
            ithaca::view::ItemRow row;
            row.title    = card_title.c_str();
            row.badge    = badge.c_str();
            row.selected = (!selected_alarm_id_.has_value() && p.pad_id == active_pad_id_);
            if (ui.itemRow("pad_card_row", row).clicked) {
                selected_alarm_id_.reset();
                active_pad_id_   = p.pad_id;
                pad_title_input_ = p.title;
                pad_body_input_  = p.text;
                refreshSnapshots();
            }
            ui.popId();
        }

        if (pad_scope_ == 0) {
            for (size_t ai = 0; ai < all_reminders_.size(); ++ai) {
                const auto& rem = all_reminders_[ai];
                if (rem.state != apchat::v2::ReminderState::Accepted &&
                    rem.state != apchat::v2::ReminderState::Ringing) {
                    continue;
                }
                ui.pushId(5000 + static_cast<int>(ai));
                const std::string clock_hm = formatClockHm(rem.fire_at_ms);
                const std::string eta_str  = formatRelativeCountdown(rem.fire_at_ms, now_ms, lang_ == "en");
                const std::string atitle   = "⏰ " + rem.text;
                const std::string abadge   = clock_hm + " · " + eta_str;
                ithaca::view::ItemRow row;
                row.title    = atitle.c_str();
                row.badge    = abadge.c_str();
                row.selected = (selected_alarm_id_.has_value() && *selected_alarm_id_ == rem.reminder_id);
                if (ui.itemRow("alarm_card_row", row).clicked) {
                    selected_alarm_id_ = rem.reminder_id;
                }
                // Draining progress bar pro aktivni budik (okno 60 min)
                const float rem_frac =
                    (rem.fire_at_ms <= now_ms)
                        ? 1.f
                        : std::clamp(static_cast<float>(rem.fire_at_ms - now_ms) / 3600000.f, 0.04f, 1.f);
                ui.progressBar(rem_frac, abadge.c_str(), left_w - 28.f);
                ui.spacing(4.f);
                ui.popId();
            }
        }
        ui.endPanel();
    }

    // Pravy sloupec: detail vybraneho budiku NEBO editor poznamky / checklistu
    if (ui.beginPanel("pad_editor_panel", {origin.x + left_w + gap, origin.y, right_w, body_h}, card_list_style)) {
        const apchat::v2::ReminderRecord* sel_alarm = nullptr;
        if (selected_alarm_id_.has_value()) {
            for (const auto& r : all_reminders_) {
                if (r.reminder_id == *selected_alarm_id_) {
                    sel_alarm = &r;
                    break;
                }
            }
        }

        if (sel_alarm != nullptr) {
            ui.eyebrow(tr("DETAIL AKTIVNÍHO BUDÍKU", "ACTIVE ALARM DETAIL"));
            const std::string big_time =
                "⏰ " + formatClockHm(sel_alarm->fire_at_ms) + " (" +
                formatRelativeCountdown(sel_alarm->fire_at_ms, now_ms, lang_ == "en") + ")";
            ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Mono, 1.3f, ithaca::view::FontWeight::Bold),
                        big_time.c_str(), ithaca::view::Ink::Aqua);
            ui.text(sel_alarm->text.c_str());
            const float rem_frac =
                (sel_alarm->fire_at_ms <= now_ms)
                    ? 1.f
                    : std::clamp(static_cast<float>(sel_alarm->fire_at_ms - now_ms) / 3600000.f, 0.04f, 1.f);
            ui.progressBar(rem_frac, nullptr, std::min(360.f, right_w - 30.f));
            ui.spacing(8.f);
            if (ui.button("alarm_snooze_5m", tr("Odložit +5 min", "Snooze +5 min")).clicked) {
                (void)service_->snoozeReminder(sel_alarm->reminder_id, now_ms, 300000ull, std::nullopt);
                refreshSnapshots();
            }
            ui.sameLine();
            if (ui.button("alarm_ack_done", tr("Potvrdit / Mám to ✓", "Confirm / Got it ✓"), primary_btn).clicked) {
                (void)service_->applyReminderOp(self_notes_conv_id_, sel_alarm->reminder_id,
                                                apchat::v2::ReminderOp::Ack, now_ms);
                selected_alarm_id_.reset();
                refreshSnapshots();
            }
            ui.sameLine();
            ithaca::view::ButtonStyle cancel_style;
            cancel_style.ink = ithaca::view::Ink::Coral;
            if (ui.button("alarm_cancel_btn", tr("Zrušit budík", "Cancel alarm"), cancel_style).clicked) {
                (void)service_->applyReminderOp(self_notes_conv_id_, sel_alarm->reminder_id,
                                                apchat::v2::ReminderOp::Cancel, now_ms);
                selected_alarm_id_.reset();
                refreshSnapshots();
            }
        } else {
            ithaca::view::InputTextOptions title_opts;
            title_opts.hint = tr("Název poznámky nebo checklistu", "Note or checklist title");
            ui.setNextWidth(std::min(380.f, right_w - 30.f));
            (void)ui.inputText("pad_title", pad_title_input_, title_opts);

            const float ed_h = show_pad_revisions_ ? std::max(110.f, body_h * 0.48f) : std::max(140.f, body_h - 110.f);
            const ithaca::view::Box editor_box{ui.cursorPos().x, ui.cursorPos().y,
                                               std::max(200.f, right_w - 24.f), ed_h};
            ithaca::view::InputTextOptions body_opts;
            body_opts.hint = tr("Obsah šifrovaného zápisníku (řádky začínající '- ' tvoří checklist)…",
                                "Encrypted scratchpad content (lines starting with '- ' form a checklist)…");
            (void)ui.inputTextMultiline("pad_body", pad_body_input_, editor_box, body_opts);

            if (ui.button("save_scratchpad_btn",
                          tr("Uložit a synchronizovat zápisník", "Save & Sync Scratchpad"),
                          primary_btn)
                    .clicked) {
                const auto conv = (pad_scope_ == 0) ? self_notes_conv_id_ : selected_conv_id_;
                auto saved = service_->commitScratchpadWord(conv, active_pad_id_, pad_title_input_, pad_body_input_);
                if (saved.ok()) {
                    refreshSnapshots();
                    status_line_ =
                        (lang_ == "en")
                            ? ("Scratchpad saved (Lamport L#" + std::to_string(saved.value().version.counter) + ").")
                            : ("Zápisník uložen (Lamport L#" + std::to_string(saved.value().version.counter) + ").");
                    status_is_error_ = false;
                }
            }

            if (show_pad_revisions_ && !pad_revisions_.empty()) {
                ui.spacing(6.f);
                ui.separatorText(tr("Historie revizí (LWW Lamport)", "Revision History (LWW Lamport)"));
                for (size_t ri = 0; ri < pad_revisions_.size(); ++ri) {
                    const auto& rev = pad_revisions_[ri];
                    ui.pushId(8000 + static_cast<int>(ri));
                    const std::string rline = "L#" + std::to_string(rev.version.counter) + ": " + rev.text;
                    ui.textWrapped(rline.c_str());
                    if (ri > 0 && ui.smallButton("restore_rev_btn", tr("Obnovit", "Restore")).clicked) {
                        pad_body_input_ = rev.text;
                        const auto conv = (pad_scope_ == 0) ? self_notes_conv_id_ : selected_conv_id_;
                        (void)service_->commitScratchpadWord(conv, active_pad_id_, pad_title_input_, pad_body_input_);
                        refreshSnapshots();
                    }
                    ui.popId();
                }
            }
        }
        ui.endPanel();
    }
    ui.setCursorPos({origin.x, origin.y + body_h});
}

void ChatGuiApp::drawSettingsTab(ithaca::view::Ui& ui) {
    const char* categories[5] = {
        tr("1. Zařízení a registrace", "1. Device & Registration"),
        tr("2. Přístupový bod AP (Brána)", "2. AP Access Point (Gateway)"),
        tr("3. Notifikace a Galerie zvuků", "3. Notifications & Sound Gallery"),
        tr("4. Vzhled a jazyk (CS / EN)", "4. Appearance & Language (CS / EN)"),
        tr("5. Záloha .apbackup a Wipe", "5. Backup .apbackup & Wipe"),
    };
    (void)ui.segmented("settings_cat_bar", categories, 5, settings_category_);
    ui.spacing(10.f);

    ithaca::view::ButtonStyle primary_btn;
    primary_btn.primary = true;

    if (settings_category_ == 0) {
        // Root Settings View: prime prejmenovani device_name, 64-hex device_id, enklava a spusteni 4-krokoveho pruvodce!
        ui.eyebrow(tr("IDENTITA A REGISTRACE TOHOTO ZAŘÍZENÍ", "THIS DEVICE IDENTITY & REGISTRATION"));

        ui.text(tr("Název tohoto zařízení:", "This Device Name:"));
        ui.setNextWidth(340.f);
        (void)ui.inputText("settings_device_name", device_name_input_,
                           ithaca::view::InputTextOptions{.hint = tr("Název zařízení", "Device name")});
        ui.sameLine();
        if (ui.button("settings_save_name_btn", tr("Uložit název", "Save Name"), primary_btn).clicked) {
            const std::string clean = trimAscii(device_name_input_);
            if (!clean.empty() && transport_ && transport_->hasDevice()) {
                auto& dev = transport_->device();
                ithaca::Status st;
                if (dev.status().registration == ithaca::ap::profile::RegistrationState::Registered) {
                    st = dev.rename(dev.status().device_id, clean);
                } else {
                    st = dev.setSetting("name", clean);
                }
                status_line_ = st.ok() ? tr("Název zařízení byl uložen.", "Device name saved.")
                                       : tr("Uložení názvu selhalo (zkontrolujte spojení s bránou).",
                                            "Failed to save device name (check gateway connection).");
                status_is_error_ = !st.ok();
            }
        }

        ui.spacing(8.f);
        const std::string dev_id_hex = hexOf(service_->deviceId());
        ui.eyebrow(tr("ID ZAŘÍZENÍ (SHA-256 · 64 HEX)", "DEVICE ID (SHA-256 · 64 HEX)"));
        ui.textFont(ithaca::view::Font::Mono, dev_id_hex.c_str(), ithaca::view::Ink::Aqua);
        ui.sameLine();
        if (ui.smallButton("settings_copy_dev_id", tr("Kopírovat ID", "Copy ID")).clicked) {
            services_.setClipboardText(dev_id_hex);
        }

        const std::string enc_info =
            std::string(tr("Hardwarové úložiště klíčů P-256: ", "P-256 Hardware Key Store: ")) + enclave_store_kind_;
        ui.textInk(ithaca::view::Ink::Label, enc_info.c_str());

        ui.spacing(10.f);
        ui.separatorText(tr("Průvodce registrací zařízení (4 kroky)", "Device Registration Wizard (4 Steps)"));
        ui.textWrapped(tr("Ověří klíč brány přes _ap.DNS TXT, TOTP trezor a zaregistruje nebo připojí toto zařízení.",
                          "Verifies gateway key via _ap.DNS TXT, checks TOTP vault, and registers or pairs this device."));
        if (ui.button("settings_open_wizard_btn",
                      tr("Spustit průvodce registrací zařízení", "Run Device Registration Wizard"),
                      primary_btn)
                .clicked) {
            wizard_step_       = 0;
            wizard_modal_open_ = true;
            enqueueTotpIpc(TotpIpcRequest{"status", {}, {}, {}, {}});
        }

        ui.spacing(10.f);
        ui.separatorText(tr("Izolovaný 2FA TOTP trezor (apchat-totp-helper)",
                            "Isolated 2FA TOTP Vault (apchat-totp-helper)"));
        if (ui.button("settings_open_totp_btn", tr("Otevřít TOTP trezor", "Open TOTP Vault")).clicked) {
            (void)launchTotpHelperWindow();
        }
    } else if (settings_category_ == 1) {
        const std::string host = extractGatewayHost(relay_input_);
        ui.eyebrow(tr("PŘÍSTUPOVÝ BOD AP (JEDINÉ FQDN → AUTOMATICKÉ _AP.DNS TXT)",
                      "AP ACCESS POINT (SINGLE FQDN → AUTOMATIC _AP.DNS TXT)"));
        ui.text(tr("Adresa přístupového bodu AP (FQDN brány):", "AP Access Point Address (Gateway FQDN):"));
        ui.setNextWidth(400.f);
        (void)ui.inputText("settings_fqdn", relay_input_,
                           ithaca::view::InputTextOptions{.hint = "relay.example.test"});
        const std::string dns_hint =
            (lang_ == "en") ? ("DNS TXT key verified automatically from _ap." + host + " over DoH")
                            : ("Klíč X25519 se čte automaticky z DNS TXT _ap." + host + " přes DoH");
        ui.hint(dns_hint.c_str());

        const char* adv_lbl = settings_adv_open_ ? tr("▾ Pokročilé", "▾ Advanced")
                                                 : tr("▸ Pokročilé…", "▸ Advanced…");
        if (ui.smallButton("settings_adv_toggle", adv_lbl).clicked) {
            settings_adv_open_ = !settings_adv_open_;
        }
        if (settings_adv_open_) {
            ui.spacing(4.f);
            ui.text(tr("Vlastní X25519 pin brány (64 hex — volitelné):",
                       "Custom Gateway X25519 Pin (64 hex — optional):"));
            ui.setNextWidth(460.f);
            (void)ui.inputText("settings_manual_pin", manual_pin_input_,
                               ithaca::view::InputTextOptions{.hint = "64 hex"});

            ui.text(tr("Sekundární failover FQDN brány (volitelné):",
                       "Secondary Failover Gateway FQDN (optional):"));
            ui.setNextWidth(400.f);
            (void)ui.inputText("settings_secondary_fqdn", secondary_relay_input_,
                               ithaca::view::InputTextOptions{.hint = "backup.example.test"});
        }

        ui.spacing(8.f);
        if (ui.button("settings_save_gateway_btn",
                      tr("Uložit bránu a obnovit spojení", "Save Gateway & Reconnect"),
                      primary_btn)
                .clicked) {
            const std::string clean_pin = trimAscii(manual_pin_input_);
            std::optional<ithaca::crypto::X25519PublicKey> pin_opt;
            bool pin_valid = true;
            if (!clean_pin.empty()) {
                pin_opt   = parseOptionalX25519Pin(clean_pin);
                pin_valid = pin_opt.has_value();
            }
            if (!pin_valid) {
                status_line_     = tr("Vlastní X25519 pin musí mít přesně 64 hex znaků.",
                                      "Custom X25519 pin must be exactly 64 hex characters.");
                status_is_error_ = true;
            } else if (transport_) {
                std::optional<ithaca::ap::transport::RelayEndpoint> sec_ep;
                if (!trimAscii(secondary_relay_input_).empty()) {
                    ithaca::ap::transport::RelayEndpoint ep;
                    ep.host = trimAscii(secondary_relay_input_);
                    sec_ep  = std::move(ep);
                }
                const ithaca::Status st = transport_->configureGateway(trimAscii(relay_input_), pin_opt, sec_ep);
                if (st.ok() && !config_.no_connect) {
                    (void)transport_->connect();
                }
                status_line_ = st.ok() ? tr("Nastavení brány uloženo a spojení obnoveno.",
                                            "Gateway settings saved and reconnecting.")
                                       : tr("Uložení nastavení brány selhalo.", "Failed to save gateway settings.");
                status_is_error_ = !st.ok();
            }
        }
    } else if (settings_category_ == 2) {
        // Soukromi na zamcene obrazovce: 3 svisle radio radky s trvalymi legendami!
        ui.eyebrow(tr("SOUKROMÍ NOTIFIKACÍ NA ZAMČENÉ OBRAZOVCE (3 ÚROVNĚ)",
                      "LOCK-SCREEN NOTIFICATION PRIVACY (3 LEVELS)"));

        struct PrivacyOption {
            const char* id;
            const char* title_cs;
            const char* title_en;
            const char* legend_cs;
            const char* legend_en;
        };
        static constexpr PrivacyOption kPrivacyRows[3] = {
            {"lock_priv_full",
             "Jméno a náhled zprávy",
             "Sender & message preview",
             "Zobrazí jméno odesílatele i začátek dešifrovaného textu na zamčené obrazovce.",
             "Displays both the sender's name and message snippet on the lock screen."},
            {"lock_priv_sender",
             "Pouze odesílatel (doporučeno)",
             "Sender name only (recommended)",
             "Skryje obsah zprávy; ukáže jen jméno kontaktu, který napsal.",
             "Hides message body; shows only the name of the contact who sent a message."},
            {"lock_priv_hidden",
             "Zcela skryto (maximální soukromí)",
             "Completely hidden (maximum privacy)",
             "Zobrazí pouze obecný text „Nová šifrovaná zpráva“ bez jména i bez obsahu.",
             "Displays only generic 'New encrypted message' with zero sender or content metadata."},
        };

        for (int p = 0; p < 3; ++p) {
            const bool active = (lock_privacy_mode_ == p);
            const std::string radio_lbl =
                std::string(active ? "◉ " : "○ ") +
                ((lang_ == "en") ? kPrivacyRows[p].title_en : kPrivacyRows[p].title_cs);
            if (ui.selectable(kPrivacyRows[p].id, radio_lbl.c_str(), active).clicked) {
                lock_privacy_mode_ = p;
                persistUiSettings();
            }
            ui.hint((lang_ == "en") ? kPrivacyRows[p].legend_en : kPrivacyRows[p].legend_cs);
            ui.spacing(4.f);
        }

        ui.spacing(8.f);
        ui.separatorText(tr("Galerie zvuků notifikací (Systémový A..F 440–880 Hz + výška tónu + smyčka + import)",
                            "Notification Sound Gallery (System A..F 440–880 Hz + Pitch + Loop + Local Import)"));

        std::vector<std::string> sound_labels;
        sound_labels.reserve(6 + imported_sounds_.size());
        for (const auto& sp : kSystemSoundPresets) {
            sound_labels.emplace_back(lang_ == "en" ? sp.label_en : sp.label_cs);
        }
        for (const auto& imp : imported_sounds_) {
            sound_labels.push_back("♪ " + imp);
        }
        std::vector<const char*> sound_ptrs;
        for (const auto& s : sound_labels) sound_ptrs.push_back(s.c_str());

        for (size_t ci = 0; ci < sound_categories_.size(); ++ci) {
            auto& cat = sound_categories_[ci];
            ui.pushId(static_cast<int>(ci));
            ui.textFont(ithaca::view::FontSpec(ithaca::view::Font::Body, 1.f, ithaca::view::FontWeight::Bold),
                        lang_ == "en" ? cat.label_en : cat.label_cs, ithaca::view::Ink::Text);
            ui.hint(lang_ == "en" ? cat.desc_en : cat.desc_cs);

            cat.preset_idx = std::clamp(cat.preset_idx, 0, static_cast<int>(sound_ptrs.size()) - 1);
            ui.setNextWidth(230.f);
            if (ui.combo("snd_preset", nullptr, cat.preset_idx, sound_ptrs.data(),
                         static_cast<int>(sound_ptrs.size()))
                    .changed) {
                if (cat.preset_idx < 6) {
                    cat.freq_hz = kSystemSoundPresets[cat.preset_idx].default_hz;
                    cat.imported_file.clear();
                } else {
                    cat.imported_file = imported_sounds_[static_cast<size_t>(cat.preset_idx - 6)];
                }
                persistUiSettings();
            }
            ui.sameLine(8.f);
            ui.setNextWidth(180.f);
            if (ui.sliderInt("snd_pitch_hz", nullptr, cat.freq_hz, 260, 1100, "%d Hz").changed) {
                persistUiSettings();
            }
            ui.sameLine(8.f);
            if (ui.checkbox("snd_loop", tr("Opakovat (loop)", "Loop"), cat.loop).changed) {
                persistUiSettings();
            }
            ui.hairline();
            ui.popId();
        }

        ui.spacing(6.f);
        ui.text(tr("Importovat kopii lokálního zvukového souboru do úložiště aplikace:",
                   "Import a local copy of an audio file into app storage:"));
        ui.setNextWidth(340.f);
        (void)ui.inputText("import_sound_path", import_sound_path_input_,
                           ithaca::view::InputTextOptions{.hint = tr("Cesta k .ogg / .wav / .m4a…", "Path to .ogg / .wav / .m4a…")});
        ui.sameLine();
        if (ui.smallButton("browse_sound_btn", tr("Vybrat…", "Browse…")).clicked) {
            std::vector<ithaca::view::FileFilter> filters = {{tr("Zvuky", "Audio"), "ogg,wav,m4a,mp3"}};
            sound_dialog_ticket_ = services_.dialogs().openFile(filters, config_.profile_dir, false);
        }
        ui.sameLine();
        if (ui.button("import_sound_copy_btn", tr("+ Importovat zvuk", "+ Import Sound")).clicked &&
            !trimAscii(import_sound_path_input_).empty() && !bg_busy_.load(std::memory_order_acquire)) {
            const std::string src_path   = trimAscii(import_sound_path_input_);
            const std::string sounds_dir = ithaca::util::u8str(ithaca::util::u8path(config_.profile_dir) / "sounds");
            const std::string safe_name  = apchat::v2::sanitizeExportFilename(
                ithaca::util::u8str(ithaca::util::u8path(src_path).filename()), "custom_sound.wav");
            import_sound_path_input_.clear();
            const bool en_msg = (lang_ == "en");

            enqueueBackgroundJob(
                tr("Kopírování zvuku do Galerie zvuků…", "Importing local sound copy…"),
                [this, src_path, sounds_dir, safe_name, en_msg]() -> std::pair<bool, std::string> {
                    if (!ithaca::io::ensurePrivateDirectory(sounds_dir).ok()) {
                        return {false, en_msg ? "Cannot create private sounds folder." : "Nelze vytvořit složku zvuků."};
                    }
                    auto raw = ithaca::io::readAll(ithaca::io::nativeVfs(), src_path, 4ull * 1024ull * 1024ull);
                    if (!raw.ok() || raw.value().empty()) {
                        return {false, en_msg ? "Cannot read audio file (max 4 MiB)." : "Zvukový soubor nelze načíst (max 4 MiB)."};
                    }
                    const std::string dst = ithaca::util::u8str(ithaca::util::u8path(sounds_dir) / safe_name);
                    if (!ithaca::io::writePrivateFile(dst, raw.value()).ok()) {
                        return {false, en_msg ? "Failed to store imported sound." : "Uložení kopie zvuku selhalo."};
                    }
                    {
                        std::lock_guard<std::mutex> lk(bg_mutex_);
                        if (std::find(imported_sounds_.begin(), imported_sounds_.end(), safe_name) ==
                            imported_sounds_.end()) {
                            imported_sounds_.push_back(safe_name);
                        }
                    }
                    persistUiSettings();
                    return {true, en_msg ? ("Imported local sound copy: " + safe_name)
                                         : ("Zvuk zkopírován do Galerie zvuků: " + safe_name)};
                });
        }
    } else if (settings_category_ == 3) {
        ui.eyebrow(tr("KLIDNÁ PALETA (STROP SVĚTLÉHO MOTIVU <= #EEEEEE) A JAZYK",
                      "CALM PALETTE (LIGHT CEILING <= #EEEEEE) & LANGUAGE"));

        const char* theme_labels[8] = {
            lang_ == "en" ? kApchatCalmThemes[0].label_en : kApchatCalmThemes[0].label_cs,
            lang_ == "en" ? kApchatCalmThemes[1].label_en : kApchatCalmThemes[1].label_cs,
            lang_ == "en" ? kApchatCalmThemes[2].label_en : kApchatCalmThemes[2].label_cs,
            lang_ == "en" ? kApchatCalmThemes[3].label_en : kApchatCalmThemes[3].label_cs,
            lang_ == "en" ? kApchatCalmThemes[4].label_en : kApchatCalmThemes[4].label_cs,
            lang_ == "en" ? kApchatCalmThemes[5].label_en : kApchatCalmThemes[5].label_cs,
            lang_ == "en" ? kApchatCalmThemes[6].label_en : kApchatCalmThemes[6].label_cs,
            lang_ == "en" ? kApchatCalmThemes[7].label_en : kApchatCalmThemes[7].label_cs,
        };
        ui.setNextWidth(260.f);
        if (ui.combo("settings_calm_theme", tr("Barevný motiv", "Color theme"), theme_index_, theme_labels, 8).changed) {
            const ithaca::gui::ThemeId chosen = kApchatCalmThemes[theme_index_].id;
            services_.defer([chosen]() { ithaca::gui::setTheme(chosen); });
            persistUiSettings();
        }

        ui.spacing(8.f);
        static constexpr const char* kLangNames[2] = {"Čeština (CS)", "English (EN)"};
        int lang_idx = (lang_ == "en") ? 1 : 0;
        if (ui.segmented("settings_language_switch", kLangNames, 2, lang_idx).changed) {
            lang_ = (lang_idx == 1) ? "en" : "cs";
            if (transport_ && transport_->hasDevice()) {
                (void)transport_->device().setSetting("language", lang_);
            }
            refreshSnapshots();
            refreshActiveConversationHistory();
        }

        ui.spacing(8.f);
        if (ui.toggle("settings_screen_guard",
                      tr("Ochrana okna proti snímání obrazovky a záznamu",
                         "Protect window against screen capture and recording"),
                      screen_capture_protected_)
                .changed) {
            (void)services_.setScreenCaptureProtected(screen_capture_protected_);
        }
    } else {
        // Kategorie 5: Asynchronni Argon2id .apbackup (M-37) a poctivy wipeDevice()!
        ui.eyebrow(tr("ŠIFROVANÁ ZÁLOHA .APBACKUP (ARGON2ID 64 MIB NA POZADÍ) A NOUZOVÝ WIPE",
                      "ENCRYPTED .APBACKUP (BACKGROUND ARGON2ID 64 MIB) & EMERGENCY WIPE"));

        ithaca::view::InputTextOptions path_opts;
        path_opts.hint = tr("Cesta k souboru .apbackup", "Path to .apbackup file");
        ui.setNextWidth(420.f);
        (void)ui.inputText("apbackup_path", backup_path_input_, path_opts);
        ui.sameLine();
        if (ui.smallButton("browse_backup_btn", tr("Vybrat…", "Browse…")).clicked) {
            std::vector<ithaca::view::FileFilter> filters = {{".apbackup", "apbackup"}};
            backup_dialog_ticket_ = services_.dialogs().saveFile(filters, backup_path_input_);
        }

        ithaca::view::InputTextOptions pass_opts;
        pass_opts.password = true;
        pass_opts.hint     = tr("Heslová fráze zálohy (.apbackup)", "Backup passphrase (.apbackup)");
        ui.setNextWidth(340.f);
        (void)ui.inputText("apbackup_pass", backup_passphrase_input_, pass_opts);

        ui.beginDisabled(bg_busy_.load(std::memory_order_acquire));
        if (ui.button("export_apbackup_btn", tr("Exportovat .apbackup", "Export .apbackup"), primary_btn).clicked) {
            auto pass_secret = std::make_shared<std::string>(backup_passphrase_input_);
            wipeString(backup_passphrase_input_);
            const std::string bpath = trimAscii(backup_path_input_);
            const std::string rlay  = trimAscii(relay_input_);
            const bool fast_kdf     = config_.fast_kdf_in_tests;
            const bool en_msg       = (lang_ == "en");

            enqueueBackgroundJob(
                tr("Šifruji zálohu .apbackup (Argon2id)…", "Encrypting .apbackup (Argon2id)…"),
                [this, pass_secret, bpath, rlay, fast_kdf, en_msg]() -> std::pair<bool, std::string> {
                    const ithaca::Status st = service_->withStoresForMigration(
                        [&](apchat::v2::ChatStoreV2& store, apchat::v2::BlobStoreV2& blobs) -> ithaca::Status {
                            apchat::v2::MigrationAccountData acc;
                            acc.user_fp       = service_->selfUserFp();
                            acc.primary_relay = rlay;
                            if (auto as = service_->loadAppSettings(); as.ok()) acc.app_settings = as.value();
                            apchat::v2::BackupExportOptions opts;
                            opts.include_blobs = true;
                            if (fast_kdf) {
                                opts.kdf_mem_kib     = 16384;
                                opts.kdf_iterations  = 1;
                                opts.kdf_parallelism = 1;
                            }
                            return apchat::v2::exportApBackup(store, &blobs, acc, *pass_secret, bpath, opts);
                        },
                        false);
                    wipeString(*pass_secret);
                    return {st.ok(), st.ok()
                                         ? (en_msg ? ".apbackup encrypted with Argon2id and saved."
                                                   : "Záloha .apbackup byla zašifrována pomocí Argon2id a uložena.")
                                         : (en_msg ? "Export .apbackup failed (check passphrase and path)."
                                                   : "Export .apbackup selhal (zadejte platnou frázi a cestu).")};
                });
        }
        ui.sameLine();
        if (ui.button("import_apbackup_btn", tr("Importovat .apbackup", "Import .apbackup")).clicked) {
            auto pass_secret = std::make_shared<std::string>(backup_passphrase_input_);
            wipeString(backup_passphrase_input_);
            const std::string bpath = trimAscii(backup_path_input_);
            const bool en_msg       = (lang_ == "en");

            enqueueBackgroundJob(
                tr("Ověřuji a obnovuji .apbackup (Argon2id)…", "Verifying & restoring .apbackup (Argon2id)…"),
                [this, pass_secret, bpath, en_msg]() -> std::pair<bool, std::string> {
                    const ithaca::Status st = service_->withStoresForMigration(
                        [&](apchat::v2::ChatStoreV2& store, apchat::v2::BlobStoreV2& blobs) -> ithaca::Status {
                            auto imp = apchat::v2::importApBackup(bpath, *pass_secret, store, &blobs);
                            if (!imp.ok()) return imp.error();
                            return ithaca::okStatus();
                        },
                        true);
                    wipeString(*pass_secret);
                    return {st.ok(), st.ok()
                                         ? (en_msg ? ".apbackup verified in staging and restored."
                                                   : "Záloha .apbackup byla ověřena ve stagingu a obnovena.")
                                         : (en_msg ? "Import .apbackup failed — live database untouched."
                                                   : "Import .apbackup selhal — živá databáze zůstala nedotčena.")};
                });
        }
        ui.endDisabled();

        ui.spacing(14.f);
        ui.separatorText(tr("Nouzové vymazání tohoto zařízení (Wipe)", "Emergency Device Wipe"));
        ui.textWrapped(tr("Nenávratně skartuje SQLite AeadVfs databázi, šifrované přílohy, profil i klíče v OS Keychain / TPM / keyringu.",
                          "Permanently shreds SQLite AeadVfs database, encrypted blobs, profile, and keys in OS Keychain / TPM / keyring."));
        if (!confirm_wipe_armed_) {
            ithaca::view::ButtonStyle arm_btn;
            arm_btn.ink = ithaca::view::Ink::Coral;
            if (ui.button("arm_wipe_btn",
                          tr("Kryptograficky smazat toto zařízení…", "Cryptographically wipe this device…"),
                          arm_btn)
                    .clicked) {
                confirm_wipe_armed_ = true;
            }
        } else {
            ui.textInk(ithaca::view::Ink::Error,
                       tr("Opravdu nenávratně skartovat veškerá data i klíče tohoto zařízení?",
                          "Permanently shred all local data and enclave keys on this device?"));
            ithaca::view::ButtonStyle danger_btn;
            danger_btn.ink = ithaca::view::Ink::Coral;
            if (ui.button("confirm_wipe_btn", tr("Ano, provést okamžitý Wipe", "Yes, wipe immediately"), danger_btn).clicked) {
                wipeSensitiveFields();
                stopTotpIpcWorker();
                (void)service_->wipeDevice();
                transport_.reset();
                confirm_wipe_armed_ = false;
                services_.requestQuit();
            }
            ui.sameLine();
            if (ui.button("cancel_wipe_btn", tr("Zrušit", "Cancel")).clicked) {
                confirm_wipe_armed_ = false;
            }
        }
    }
}

void ChatGuiApp::draw(ithaca::view::Ui& ui) {
    const ithaca::view::Box full = ui.area();
    ithaca::view::PanelStyle root_style;
    root_style.background = true;
    root_style.padding    = 14.f;

    if (ui.beginPanel("apchat_root", full, root_style)) {
        drawTopHeaderAndGatewayBanner(ui);

        if (!device_configured_ || wizard_modal_open_) {
            const ithaca::view::Vec avail = ui.available();
            const ithaca::view::Box wiz_box{
                ui.cursorPos().x,
                ui.cursorPos().y,
                std::max(200.f, avail.x),
                std::max(140.f, avail.y - 32.f),
            };
            if (ui.beginScroll("wizard_scroll", wiz_box)) {
                drawRegistrationWizard(ui, wizard_modal_open_);
                ui.endScroll();
            }
        } else {
            // 4 hlavni operacni zalozky Varianty 2 (ZADNA zalozka Pruvodce v hlavni navigaci — M-46!)
            const char* main_tabs[4] = {
                tr("Chaty", "Chats"),
                tr("Kontakty", "Contacts"),
                tr("Zápisníky", "Scratchpads"),
                tr("Nastavení", "Settings"),
            };
            const int prev_tab = main_tab_;
            if (ui.tabBar("main_tabs", main_tabs, 4, main_tab_).changed) {
                if (prev_tab != main_tab_) {
                    // Pri odchodu nebo navratu do Nastaveni VZDY resetovat na korenovy pohled Nastaveni!
                    if (prev_tab == static_cast<int>(ChatMainTab::Settings) ||
                        main_tab_ == static_cast<int>(ChatMainTab::Settings)) {
                        settings_category_  = 0;
                        confirm_wipe_armed_ = false;
                        settings_adv_open_  = false;
                    }
                    if (prev_tab == static_cast<int>(ChatMainTab::Contacts)) {
                        closeContactQrCamera();
                    }
                }
                refreshSnapshots();
                if (main_tab_ == static_cast<int>(ChatMainTab::Chats)) {
                    refreshActiveConversationHistory();
                }
            }
            ui.spacing(8.f);

            const ithaca::view::Vec avail = ui.available();
            const ithaca::view::Box content_box{
                ui.cursorPos().x,
                ui.cursorPos().y,
                std::max(200.f, avail.x),
                std::max(140.f, avail.y - 32.f),
            };

            if (main_tab_ == static_cast<int>(ChatMainTab::Chats)) {
                drawChatsTab(ui);
            } else if (main_tab_ == static_cast<int>(ChatMainTab::Scratchpads)) {
                drawScratchpadsTab(ui);
            } else if (ui.beginScroll("tab_scroll", content_box)) {
                if (main_tab_ == static_cast<int>(ChatMainTab::Contacts)) {
                    drawContactsTab(ui);
                } else {
                    drawSettingsTab(ui);
                }
                ui.endScroll();
            }
        }

        if (!status_line_.empty()) {
            ui.statusBar(status_line_.c_str(),
                         status_is_error_ ? ithaca::view::StatusKind::Error : ithaca::view::StatusKind::Ok);
        } else {
            const std::string prof_msg =
                std::string(tr("Profil: ", "Profile: ")) + config_.profile_dir + " · enkláva: " + enclave_store_kind_;
            ui.statusBar(prof_msg.c_str(), ithaca::view::StatusKind::Info);
        }
        ui.endPanel();
    }
}

int runChatGuiWindow(const ChatGuiConfig& config, int gui_argc, char** gui_argv) {
    auto prepared = prepareChatGuiRuntime(config);
    if (!prepared.ok()) {
        if (prepared.error().code == ithaca::ErrorCode::Busy) {
            std::fprintf(stderr, "error: the profile is open in another process (is apchat already running on the same folder?)\n");
            return kExitProfile;
        }
        std::fprintf(stderr, "error: %s\n", ithaca::errorText(prepared.error()).c_str());
        return kExitFailed;
    }

    auto shared_runtime = std::make_shared<std::optional<PreparedChatGuiRuntime>>(std::move(prepared.value()));

    ithaca::gui::AppSpec spec;
    spec.app_id     = "apchat";
    spec.title      = (config.language == "en") ? "APChat — End-to-End Encrypted Chat"
                                                : "APChat — Koncově šifrovaný chat";
    spec.width      = 1260;
    spec.height     = 820;
    spec.min_width  = 860;
    spec.min_height = 560;
    spec.theme      = config.initial_theme;
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    spec.allow_test_capture_hooks = true;
#else
    spec.allow_test_capture_hooks = false;
#endif

    return ithaca::gui::runApp(
        spec,
        [config, shared_runtime](ithaca::gui::AppServices& services) -> std::unique_ptr<ithaca::view::IApp> {
            if (!shared_runtime->has_value()) return nullptr;
            PreparedChatGuiRuntime rt = std::move(**shared_runtime);
            shared_runtime->reset();
            return std::make_unique<ChatGuiApp>(services, config, std::move(rt));
        },
        gui_argc, gui_argv);
}

}  // namespace apchat::app
