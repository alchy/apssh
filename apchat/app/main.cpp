// @component apchat-app
// @purpose   Program apchat (v2): nativni desktopove okno nad ithaca::gui (vychozi, window, gui) a CLI nad ChatServiceV2 + IthacaTransportAdapter (status, register, device-add, approve, devices, chat, history) s PlatformDeviceKeys + PlatformSecretStore (C-07) a Zero-TOFU DNS TXT / --pin (H-01).
// @depends   core, util, io, crypto, ap_codec, ap_control, ap_identity, ap_secure, ap_device, apchat_protocol_v2, apchat_store_v2, apchat_service_v2, apchat_transport_v2
// @thread    main
#if defined(APCHAT_HAS_GUI) && APCHAT_HAS_GUI
#  include "chat_gui_app.h"
#endif

#include <apchat/v2/frames.h>
#include <apchat/v2/ithaca_transport.h>
#include <apchat/v2/service.h>
#include <apchat/v2/store.h>
#include <ithaca/ap/codec/cbor.h>
#include <ithaca/ap/codec/text.h>
#include <ithaca/ap/device/device.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/platform_secret_store.h>
#include <ithaca/crypto/random.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/tls.h>
#include <ithaca/io/native_vfs.h>
#include <ithaca/io/private_file.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/i18n.h>
#include <ithaca/util/utf8_path.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#if defined(_WIN32)
#  include <windows.h>
#endif

using namespace ithaca;
using namespace ithaca::ap;

namespace {

constexpr int kExitOk         = 0;
constexpr int kExitFailed     = 1;
constexpr int kExitUsage      = 2;
constexpr int kExitConnection = 3;
constexpr int kExitProfile    = 4;
constexpr int kExitTimeout    = 5;

using Clock = std::chrono::steady_clock;

const char* T(const char* en) { return util::i18n::tr(en); }

constexpr std::pair<const char*, const char*> kCzech[] = {
    {"usage: apchat [--profile <folder>] [--relay <name>] [--pin <64-hex>] [--name <name>] [--lang en|cs] [--timeout <s>] [--wait <s>] [command]\n"
     "commands:\n"
     "  window | gui [--no-connect]     native desktop window (default)\n"
     "  status                          profile, account and connection state\n"
     "  register <e-mail>               create an account (first device)\n"
     "  device-add <e-mail>             add this device to an account\n"
     "  approve                         approve the request of another device\n"
     "  devices                         devices of the account\n"
     "  chat [on | off]                 conversations and unread counts / turn the chat on or off\n"
     "  chat notes [-- <text>]          chat in your notes interactively, or send one message and wait for delivery\n"
     "  history notes [--limit N]       last messages (up to 500)\n",
     "použití: apchat [--profile <složka>] [--relay <jméno>] [--pin <64-hex>] [--name <jméno>] [--lang en|cs] [--timeout <s>] [--wait <s>] [příkaz]\n"
     "příkazy:\n"
     "  window | gui [--no-connect]     nativní desktopové okno (výchozí)\n"
     "  status                          profil, účet a stav spojení\n"
     "  register <e-mail>               založí účet (první zařízení)\n"
     "  device-add <e-mail>             přidá toto zařízení k účtu\n"
     "  approve                         schválí žádost jiného zařízení\n"
     "  devices                         zařízení účtu\n"
     "  chat [on | off]                 konverzace a počty nepřečtených / zapne nebo vypne chat\n"
     "  chat notes [-- <text>]          interaktivní chat v Poznámkách, nebo pošle jednu zprávu a čeká na doručení\n"
     "  history notes [--limit N]       poslední zprávy (nejvýš 500)\n"},
    {"error: %s\n", "chyba: %s\n"},
    {"error: %s: %s\n", "chyba: %s: %s\n"},
    {"wrong option or its value: %s", "špatná volba nebo její hodnota: %s"},
    {"unknown command: %s", "neznámý příkaz: %s"},
    {"option --%s", "volba --%s"},
    {"the profile cannot be opened", "profil nejde otevřít"},
    {"the profile is open in another process (is apchat already running on the same folder?)",
     "profil má otevřený jiný proces (neběží už apchat nad stejnou složkou?)"},
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    {"WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n",
     "POZOR: APSSH_TEST_ROOT_FILE – certifikát relay se ověřuje testovacím kořenem, ne úložištěm systému\n"},
#endif
    {"connection to the relay", "spojení s relay"},
    {"error: the relay did not prove itself with the expected key or certificate - the connection was refused\n",
     "chyba: relay se neprokázal očekávaným klíčem nebo certifikátem – spojení odmítnuto\n"},
    {"error: timed out\n", "chyba: vypršel čas\n"},
    {"error: the relay refused operation %s: %s", "chyba: relay odmítl operaci %s: %s"},
    {" (try again in %u s)", " (zkus to znovu za %u s)"},
    {"error: the change cannot be stored in the profile (%s): %s\n", "chyba: změnu nejde uložit do profilu (%s): %s\n"},
    {"the relay does not know this device in the account (it was revoked or the account was created again)\n",
     "relay toto zařízení v účtu nezná (bylo odvoláno nebo byl účet založen znovu)\n"},
    {"error: the connection to the relay ended (%s)\n", "chyba: spojení s relay skončilo (%s)\n"},
    {"error: this device has no account (apchat register or apchat device-add)\n",
     "chyba: toto zařízení nemá účet (apchat register nebo apchat device-add)\n"},
    {"error: this device already has an account (apchat status)\n", "chyba: toto zařízení už účet má (apchat status)\n"},
    {"profile:       %s\n", "profil:        %s\n"},
    {"device:        %s (%s, %s)\n", "zařízení:      %s (%s, %s)\n"},
    {"keys:          %s\n", "klíče:         %s\n"},
    {"relay:         %s\n", "relay:         %s\n"},
    {"(not set)", "(nenastaven)"},
    {"account:       %s", "účet:          %s"},
    {" (%s, devices %zu)", " (%s, zařízení %zu)"},
    {"account fingerprint:\n", "otisk účtu:\n"},
    {"connection:    %s\n", "spojení:       %s\n"},
    {"Code from the phone (6 digits): ", "Kód z telefonu (6 číslic): "},
    {"error: no code was entered, registration cancelled\n", "chyba: nebyl zadán kód, registrace zrušena\n"},
    {"error: no code was entered\n", "chyba: nebyl zadán kód\n"},
    {"code from the phone", "kód z telefonu"},
    {"registration", "registrace"},
    {"An e-mail with a link was sent to the address. Registration code: %s\n"
     "The page from the e-mail must show the same code. Waiting for the e-mail to be confirmed...\n",
     "Na adresu přišel e-mail s odkazem. Registrační kód: %s\n"
     "Stránka z e-mailu musí ukázat stejný kód. Čekám na potvrzení e-mailu…\n"},
    {"The e-mail is confirmed. Add the account to the authenticator app in your phone (QR code on the page).\n",
     "E-mail je potvrzený. Přidej účet do autentizační aplikace v telefonu (QR kód na stránce).\n"},
    {"The code did not pass (%s). Try again.\n", "Kód neprošel (%s). Zkus to znovu.\n"},
    {"Account created: %s\nAccount fingerprint (compared when another device is added):\n",
     "Účet založen: %s\nOtisk účtu (porovnává se při přidání dalšího zařízení):\n"},
    {"error: registration ended without an account (%s)\n", "chyba: registrace skončila bez účtu (%s)\n"},
    {"Pairing code - must be the same on the approving computer (apchat approve):\n",
     "Párovací kód – musí být stejný na schvalujícím počítači (apchat approve):\n"},
    {"Does the code match on both devices? [y/N]: ", "Souhlasí kód na obou zařízeních? [a/N]: "},
    {"confirmation of the pairing code", "potvrzení párovacího kódu"},
    {"Waiting for approval on a computer of the account...\n", "Čekám na schválení na počítači účtu…\n"},
    {"Adding cancelled: the pairing code was not confirmed.\n", "Přidání zrušeno: párovací kód nebyl potvrzen.\n"},
    {"adding the device", "přidání zařízení"},
    {"The request is at the relay. On a computer of the account run: apchat approve (or approve it in the window)\n",
     "Žádost je u relay. Na počítači účtu spusť: apchat approve (nebo ji schval v okně)\n"},
    {"This device is in the account %s. Account fingerprint:\n", "Toto zařízení je v účtu %s. Otisk účtu:\n"},
    {"error: adding ended without a result (%s)\n", "chyba: přidání skončilo bez výsledku (%s)\n"},
    {"Waiting for a request to add a device...\n", "Čekám na žádost o přidání zařízení…\n"},
    {"Device '%s' (%s) from address %s asks to be added to the account.\n", "Zařízení „%s“ (%s) z adresy %s žádá o přidání do účtu.\n"},
    {"WARNING: it replaces the device of the same name (%s).\n", "POZOR: nahrazuje zařízení stejného jména (%s).\n"},
    {"Pairing code - must be the same on the new device:\n", "Párovací kód – musí být stejný na novém zařízení:\n"},
    {"Does the code match and do you want to add the device? [y/N]: ", "Souhlasí kód a chceš zařízení přidat? [a/N]: "},
    {"decision on the request", "rozhodnutí o žádosti"},
    {"The request was handled elsewhere in the meantime (%s).\n", "Žádost mezitím vyřídilo jiné zařízení (%s).\n"},
    {"The device has been added to the account.\n", "Zařízení je přidané do účtu.\n"},
    {"The request was rejected.\n", "Žádost byla zamítnuta.\n"},
    {"Devices of the account according to the profile (without a connection to the relay):\n",
     "Zařízení účtu podle profilu (bez spojení s relay):\n"},
    {"Account %s:\n", "Účet %s:\n"},
    {"  (this device)", "  (toto zařízení)"},
    {"error: the chat store cannot be opened: %s\n", "chyba: úložiště chatu nejde otevřít: %s\n"},
    {"Chat is on.\n", "Chat je zapnutý.\n"},
    {"Chat is off.\n", "Chat je vypnutý.\n"},
    {"Me (notes)", "Já (Poznámky)"},
    {"%s – unread %llu\n", "%s – nepřečtené %llu\n"},
    {"error: unknown conversation '%s' (so far only: notes)\n", "chyba: neznámá konverzace „%s“ (zatím jen: notes)\n"},
    {"error: the message is empty, too long (at most 8192 bytes) or contains control characters\n",
     "chyba: zpráva je prázdná, příliš dlouhá (nejvýš 8192 bajtů) nebo obsahuje řídicí znaky\n"},
    {"error: the chat cannot send: %s\n", "chyba: chat nemůže poslat: %s\n"},
    {"Delivered.\n", "Doručeno.\n"},
    {"Not delivered yet; it will be delivered when another device of yours runs apchat.\n",
     "Zatím nedoručeno; doručí se, až bude apchat běžet na jiném tvém zařízení.\n"},
    {"Notes across your devices. Type a message and press Enter; end with Ctrl+D (Ctrl+Z on Windows).\n",
     "Poznámky mezi tvými zařízeními. Napiš zprávu a stiskni Enter; konec Ctrl+D (na Windows Ctrl+Z).\n"},
    {"me", "já"},
    {"chat history", "historie chatu"},
    {"the interface cannot start", "okno nejde spustit"},
    {"Press Enter to close this window.\n", "Okno zavřete klávesou Enter.\n"},
    {"WARNING: this profile has the role %s; apchat devices have the role client. Create a new profile for apchat.\n",
     "POZOR: tento profil má roli %s; zařízení apchat mají roli client. Pro apchat založ nový profil.\n"},
};

void registerCzech() {
    for (const auto& [en, cs] : kCzech) util::i18n::add(en, cs);
}

void useLanguage(const std::string& key) {
    if (key == "cs") util::i18n::setLang(util::i18n::Lang::Cz);
    else if (key == "en") util::i18n::setLang(util::i18n::Lang::En);
}

std::string environmentValue(const char* name) {
    const char* value = std::getenv(name);  // NOLINT(concurrency-mt-unsafe)
    return value == nullptr ? std::string() : std::string(value);
}

struct Arguments {
    std::string              profile;
    std::string              relay;
    std::string              secondary_relay;
    std::string              pin_hex;
    std::string              name;
    std::string              language;
    int                      timeout_s  = 30;
    int                      wait_s     = -1;
    long long                limit      = 20;
    bool                     no_connect = false;
    bool                     gui_hidden = false;
    std::string              gui_frames;
    std::string              gui_screenshot;
    bool                     have_text = false;
    std::string              text;
    std::string              command;
    std::vector<std::string> positional;
};

int usage(const std::string& problem = std::string()) {
    if (!problem.empty()) std::fprintf(stderr, T("error: %s\n"), problem.c_str());
    std::fprintf(stderr, "%s", T(kCzech[0].first));
    return kExitUsage;
}

std::string formatted(const char* format, const std::string& value) {
    const int size = std::snprintf(nullptr, 0, format, value.c_str());
    if (size <= 0) return format;
    std::string out(static_cast<size_t>(size) + 1, '\0');
    std::snprintf(out.data(), out.size(), format, value.c_str());
    out.resize(static_cast<size_t>(size));
    return out;
}

bool parseNumber(const std::string& text, long long& out) {
    if (text.empty() || text.size() > 15) return false;
    long long value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + (c - '0');
    }
    out = value;
    return true;
}

bool parseArguments(int argc, char** argv, Arguments& out) {
    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];
        const auto value = [&](std::string& target) {
            if (index + 1 >= argc) return false;
            target = argv[++index];
            return true;
        };
        const auto number = [&](long long& target) {
            std::string text;
            return value(text) && parseNumber(text, target);
        };
        long long parsed = 0;
        bool      ok     = true;
        if (argument == "--" && out.command == "chat") {
            out.have_text = true;
            for (++index; index < argc; ++index) {
                if (!out.text.empty()) out.text += ' ';
                out.text += argv[index];
            }
            break;
        }
        if (argument == "--profile") ok = value(out.profile);
        else if (argument == "--relay") ok = value(out.relay);
        else if (argument == "--secondary-relay") ok = value(out.secondary_relay);
        else if (argument == "--pin" || argument == "--service-key") ok = value(out.pin_hex) && !out.pin_hex.empty();
        else if (argument == "--name") ok = value(out.name);
        else if (argument == "--lang") ok = value(out.language) && (out.language == "en" || out.language == "cs");
        else if (argument == "--timeout") { ok = number(parsed) && parsed > 0 && parsed <= 86400; out.timeout_s = static_cast<int>(parsed); }
        else if (argument == "--wait") { ok = number(parsed) && parsed <= 86400 * 30; out.wait_s = static_cast<int>(parsed); }
        else if (argument == "--limit") { ok = number(parsed) && parsed > 0 && parsed <= 500; out.limit = parsed; }
        else if (argument == "--no-connect") out.no_connect = true;
        else if (argument == "--hidden") out.gui_hidden = true;
        else if (argument == "--frames") { ok = number(parsed) && parsed > 0 && parsed <= 1000000; out.gui_frames = std::to_string(parsed); }
        else if (argument == "--screenshot") ok = value(out.gui_screenshot) && !out.gui_screenshot.empty();
        else if (argument.rfind("--", 0) == 0) ok = false;
        else if (out.command.empty()) out.command = argument;
        else out.positional.push_back(argument);
        if (!ok) {
            usage(formatted(T("wrong option or its value: %s"), argument));
            return false;
        }
    }
    if (out.command.empty()) out.command = "window";
    return true;
}

std::optional<std::string> readLine(const char* prompt) {
    std::printf("%s", prompt);
    std::fflush(stdout);
    std::string line;
    if (!std::getline(std::cin, line)) return std::nullopt;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    return line;
}

bool confirm(const char* question) {
    const std::optional<std::string> answer = readLine(question);
    return answer.has_value() &&
           (*answer == "y" || *answer == "Y" || *answer == "yes" || *answer == "a" || *answer == "A" || *answer == "ano");
}

std::string hexOf(std::span<const uint8_t> bytes) { return codec::toHexLower(bytes); }

void printCode(const secure::Fingerprint& code) {
    const std::string display = secure::fingerprintDisplay(code);
    size_t            start   = 0;
    while (start <= display.size()) {
        const size_t end = display.find('\n', start);
        std::printf("    %s\n", display.substr(start, end == std::string::npos ? std::string::npos : end - start).c_str());
        if (end == std::string::npos) break;
        start = end + 1;
    }
}

int report(const std::string& what, const Status& status, int exit_code) {
    std::fprintf(stderr, T("error: %s: %s\n"), what.c_str(), errorText(status).c_str());
    return status.code == ErrorCode::Timeout ? kExitTimeout : exit_code;
}

std::atomic<bool> g_finished{false};

#if defined(_WIN32)
std::atomic<bool> g_interrupted{false};
bool ownConsole() {
    DWORD processes[2] = {};
    return GetConsoleProcessList(processes, 2) == 1;
}
#endif

std::string clockOf(uint64_t ms) {
    const auto seconds = static_cast<std::time_t>(ms / 1000);
    std::tm    local{};
#if defined(_WIN32)
    localtime_s(&local, &seconds);
#else
    localtime_r(&seconds, &local);
#endif
    char text[16] = {};
    std::strftime(text, sizeof(text), "%H:%M", &local);
    return text;
}

std::string safeText(std::string_view text, std::string_view indent) {
    static const std::string kReplacement = "\xEF\xBF\xBD";
    std::string              out;
    size_t                   i = 0;
    while (i < text.size()) {
        const auto byte   = static_cast<unsigned char>(text[i]);
        size_t     length = byte < 0x80 ? 1 : (byte >> 5) == 0x6 ? 2 : (byte >> 4) == 0xE ? 3 : (byte >> 3) == 0x1E ? 4 : 0;
        uint32_t   code   = length == 1 ? byte : length == 2 ? (byte & 0x1F) : length == 3 ? (byte & 0x0F) : (byte & 0x07);
        bool       valid  = length != 0 && i + length <= text.size();
        for (size_t k = 1; valid && k < length; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            valid           = (next & 0xC0) == 0x80;
            code            = (code << 6) | (next & 0x3F);
        }
        if (!valid) {
            out += kReplacement;
            ++i;
            continue;
        }
        if (code == '\n') {
            out += '\n';
            out += indent;
        } else if (code == '\t') {
            out += '\t';
        } else if (code < 0x20 || code == 0x7F || (code >= 0x80 && code <= 0x9F) ||
                   (code >= 0x202A && code <= 0x202E) || (code >= 0x2066 && code <= 0x2069)) {
            out += kReplacement;
        } else {
            out.append(text.substr(i, length));
        }
        i += length;
    }
    return out;
}

std::string extractV2MessageText(const apchat::v2::MessageFrameV2& frame) {
    auto dec = codec::decodeCbor(frame.payload_cbor);
    if (dec.ok() && dec.value().isMap()) {
        if (const auto* t = dec.value().find("text"); t != nullptr && t->isText()) {
            return std::string(t->asText());
        }
    }
    return "[" + frame.kind + "]";
}

std::string defaultProfile() {
    std::string base = environmentValue(util::kConfigDirEnv);
    if (base.empty()) base = util::defaultConfigDirCandidates(util::ConfigDirScope::Local).primary;
    if (base.empty()) return {};
    return util::u8str(util::u8path(base) / "apchat");
}

bool useSoftwareTestKeys() noexcept {
#if defined(APCHAT_ENABLE_TEST_HOOKS)
    return !environmentValue("APSSH_TEST_ROOT_FILE").empty() ||
           !environmentValue("APCHAT_TEST_SOFTWARE_KEYS").empty();
#else
    return false;
#endif
}

struct Program {
    Arguments                                    arguments;
    std::string                                  profile_dir;
    std::string                                  store_dir;
    std::string                                  store_kind;
    std::unique_ptr<device::Device>              device;
    std::shared_ptr<crypto::DeviceKeys>          device_keys;

    int timeoutMs() const { return arguments.timeout_s * 1000; }

    int open() {
        profile_dir = arguments.profile.empty() ? defaultProfile() : arguments.profile;
        store_dir   = util::u8str(util::u8path(profile_dir) / "v2.store");
        if (const Status st = io::ensurePrivateDirectory(profile_dir); !st.ok()) {
            return report(T("the profile cannot be opened"), st, kExitProfile);
        }

        const bool sw_keys = useSoftwareTestKeys();
        auto dk = apchat::v2::openProfileDeviceKeys(profile_dir, sw_keys);
        if (!dk.ok()) {
            return report(T("the profile cannot be opened"), dk.error(), kExitProfile);
        }
        device_keys = dk.take();
        if (const auto* pdk = dynamic_cast<const crypto::PlatformDeviceKeys*>(device_keys.get())) {
            store_kind = pdk->storeKind();
        } else {
            store_kind = sw_keys ? "software_test" : crypto::PlatformSecretStore::backendName();
        }

        std::optional<crypto::X25519PublicKey> parsed_pin;
        if (!arguments.pin_hex.empty()) {
            auto bytes = codec::fromHex(arguments.pin_hex);
            if (!bytes.ok() || bytes.value().size() != 32) {
                return usage(formatted(T("wrong option or its value: %s"), "--pin"));
            }
            crypto::X25519PublicKey pk{};
            std::copy(bytes.value().begin(), bytes.value().end(), pk.begin());
            parsed_pin = pk;
        }

        device::Device::Options options;
        options.directory                  = profile_dir;
        options.log_to_profile             = true;
        options.device_keys                = device_keys;
        options.external_key_store_name    = store_kind;
        options.client_role_applications   = {std::string(apchat::v2::kApchatApplicationName)};
        options.contact_applications       = {std::string(apchat::v2::kApchatApplicationName)};
        options.default_realm              = std::string(apchat::v2::kApchatDefaultRealm);
        options.require_service_key_pin    = true;
        options.allow_unverified_tofu      = false;
        if (parsed_pin.has_value()) {
            options.primary_service_key_pin = parsed_pin;
        }

#if defined(APCHAT_ENABLE_TEST_HOOKS)
        const std::string env_realm = environmentValue("AP_REALM");
        if (!env_realm.empty()) {
            options.default_realm = env_realm;
        }
        const std::string test_root = environmentValue("APSSH_TEST_ROOT_FILE");
        if (!test_root.empty()) {
            std::ifstream              file(util::u8path(test_root), std::ios::binary);
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            Result<crypto::TlsTrust>   trust = crypto::TlsTrust::testRoot(bytes);
            if (!trust.ok()) return report("APSSH_TEST_ROOT_FILE", trust.error(), kExitUsage);
            options.transport.trust = trust.take();
            std::fprintf(stderr, "%s",
                         T("WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n"));
        }
#endif

        Result<std::unique_ptr<device::Device>> opened = device::Device::open(std::move(options));
        if (!opened.ok()) {
            if (opened.error().code == ErrorCode::Busy) {
                std::fprintf(stderr, T("error: %s\n"),
                             T("the profile is open in another process (is apchat already running on the same folder?)"));
                return kExitProfile;
            }
            return report(T("the profile cannot be opened"), opened.error(), kExitProfile);
        }
        device = opened.take();

        const device::DeviceStatus st = device->status();
        if (st.settings.role != control::DeviceRole::Client) {
            if (st.registration == profile::RegistrationState::Unregistered) {
                const Status role = device->setSetting("role", "client");
                if (!role.ok()) return report(formatted(T("option --%s"), "role"), role, kExitProfile);
            } else {
                std::fprintf(stderr,
                             T("WARNING: this profile has the role %s; apchat devices have the role client. Create a new profile for apchat.\n"),
                             control::deviceRoleName(st.settings.role));
            }
        }
#if defined(APCHAT_ENABLE_TEST_HOOKS)
        if (!env_realm.empty() && device->status().registration == profile::RegistrationState::Unregistered) {
            (void)device->setSetting("realm", env_realm);
        }
#endif
        if (parsed_pin.has_value()) {
            const Status pst = device->setPrimaryServiceKeyPin(*parsed_pin);
            if (!pst.ok()) return report(formatted(T("option --%s"), "pin"), pst, kExitUsage);
        }
        const std::pair<const char*, const std::string*> settings[] = {
            {"relay", &arguments.relay},
            {"name", &arguments.name},
            {"language", &arguments.language},
        };
        for (const auto& [key, val] : settings) {
            if (val->empty()) continue;
            if (std::string(key) == "name" && device->status().registration != profile::RegistrationState::Unregistered) {
                continue;
            }
            const Status stored = device->setSetting(key, *val);
            if (!stored.ok()) {
                return report(formatted(T("option --%s"), std::string(key) == "language" ? "lang" : key), stored, kExitUsage);
            }
        }
        useLanguage(arguments.language.empty() ? device->status().settings.language : arguments.language);
        return kExitOk;
    }

    Result<std::unique_ptr<apchat::v2::ChatServiceV2>> openV2Service() {
        if (const Status st = io::ensurePrivateDirectory(store_dir); !st.ok()) return st;

        crypto::SecretBytes master_key;
        if (useSoftwareTestKeys()) {
            const auto tkp_path = util::u8path(store_dir) / ".test_ephemeral_mk";
            const std::string tkp = util::u8str(tkp_path);
            std::error_code ec;
            if (std::filesystem::is_regular_file(tkp_path, ec)) {
                auto raw = io::readAll(io::nativeVfs(), tkp, 64);
                if (!raw.ok() || raw.value().size() != 32) {
                    return makeError(ErrorCode::Format, "invalid test store key");
                }
                master_key = crypto::SecretBytes(raw.value());
                crypto::secureZero(raw.value().data(), raw.value().size());
            } else {
                std::array<uint8_t, 32> rnd{};
                if (const Status st = crypto::randomBytes(rnd); !st.ok()) return st;
                master_key = crypto::SecretBytes(rnd);
                crypto::secureZero(rnd.data(), rnd.size());
                if (const Status st = io::writePrivateFile(tkp, master_key.view()); !st.ok()) return st;
            }
        } else {
            auto sid = crypto::PlatformDeviceKeys::profileIdFromDirectory(store_dir);
            if (!sid.ok()) return sid.error();
            auto loaded = crypto::PlatformSecretStore::loadOrCreateSecret(
                apchat::v2::kApchatKeychainServiceName, "store-master-key:" + sid.value(), store_dir, 32);
            if (!loaded.ok()) return loaded.error();
            master_key = std::move(loaded.value());
        }

        apchat::v2::ChatServiceV2Config cfg;
        cfg.store_dir          = store_dir;
        cfg.master_key         = std::move(master_key);
        cfg.shared_device_keys = device_keys;
        if (device) {
            cfg.primary_relay = device->status().settings.relay;
        }
        auto svc = apchat::v2::ChatServiceV2::open(std::move(cfg));
        if (!svc.ok()) return svc.error();
        if (device) {
            const auto dst = device->status();
            if (!dst.user_id.empty() && dst.safety_code.has_value()) {
                (void)svc.value()->setSelfAccountIdentity(dst.user_id, *dst.safety_code, {}, {});
            }
        }
        return svc;
    }

    int connect() {
        const Status started = device->connect();
        if (!started.ok()) {
            if (started.code == ErrorCode::VerificationFailed) {
                std::fprintf(stderr, "%s",
                             T("error: the relay did not prove itself with the expected key or certificate - the connection was refused\n"));
            }
            return report(T("connection to the relay"), started,
                          started.code == ErrorCode::InvalidArgument ? kExitUsage : kExitConnection);
        }
        const Status ready = device->waitConnected(timeoutMs());
        if (!ready.ok()) return report(T("connection to the relay"), ready, kExitConnection);
        return kExitOk;
    }

    template <typename Handler>
    int pump(int limit_ms, Handler&& handler) {
        const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(limit_ms < 0 ? 0 : limit_ms);
        for (;;) {
            int wait_ms = 500;
            if (limit_ms >= 0) {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
                if (left <= 0) {
                    std::fprintf(stderr, "%s", T("error: timed out\n"));
                    return kExitTimeout;
                }
                wait_ms = static_cast<int>(left < 500 ? left : 500);
            }
            for (const device::Event& event : device->waitEvents(wait_ms)) {
                const std::optional<int> handled = handler(event);
                if (handled.has_value()) return *handled;
                if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
                    std::fprintf(stderr, T("error: the relay refused operation %s: %s"),
                                 failed->operation.c_str(), failed->error.c_str());
                    if (failed->retry_after != 0) std::fprintf(stderr, T(" (try again in %u s)"), failed->retry_after);
                    std::fprintf(stderr, "\n");
                    return kExitFailed;
                }
                if (const auto* storage = std::get_if<device::StorageFailed>(&event)) {
                    std::fprintf(stderr, T("error: the change cannot be stored in the profile (%s): %s\n"),
                                 storage->what.c_str(), storage->detail.c_str());
                    return kExitProfile;
                }
                if (std::holds_alternative<device::AccountLost>(event)) {
                    std::fprintf(stderr, "%s",
                                 T("the relay does not know this device in the account (it was revoked or the account was created again)\n"));
                }
                if (const auto* changed = std::get_if<device::ConnectionChanged>(&event)) {
                    if (changed->link == connection::ControlConnection::LinkPhase::Stopped) {
                        std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"),
                                     control::closeReasonName(changed->close_reason));
                        return kExitConnection;
                    }
                }
            }
        }
    }

    int requireAccount() {
        if (device->status().registration == profile::RegistrationState::Registered) return kExitOk;
        std::fprintf(stderr, "%s", T("error: this device has no account (apchat register or apchat device-add)\n"));
        return kExitFailed;
    }

    std::string authorOf(const secure::DeviceId& origin) {
        if (origin == device->status().device_id) return T("me");
        for (const device::DeviceRecord& record : device->devices()) {
            if (record.device_id == origin) return safeText(record.name, " ");
        }
        return hexOf(origin).substr(0, 12);
    }

    int status();
    int registerAccount();
    int deviceAdd();
    int approve();
    int devices();
    int chatCommand();
    int history();
};

void printDevices(const std::vector<device::DeviceRecord>& devices) {
    for (const device::DeviceRecord& record : devices) {
        const char* state = !record.status_known && !record.this_device ? "?" : (record.online ? "online" : "offline");
        std::printf("  %-32s %-8s %s  %-7s %s%s\n",
                    safeText(record.name, " ").c_str(),
                    identity::deviceClassName(record.device_class),
                    hexOf(record.device_id).substr(0, 12).c_str(),
                    state,
                    control::deviceRoleName(record.info.role),
                    record.this_device ? T("  (this device)") : "");
    }
}

int Program::status() {
    const device::DeviceStatus before = device->status();
    std::printf(T("profile:       %s\n"), before.directory.c_str());
    std::printf(T("device:        %s (%s, %s)\n"),
                safeText(before.settings.name, " ").c_str(),
                identity::deviceClassName(before.settings.device_class),
                control::deviceRoleName(before.settings.role));
    std::printf(T("keys:          %s\n"), store_kind.c_str());
    std::printf(T("relay:         %s\n"), before.settings.relay.empty() ? T("(not set)") : before.settings.relay.c_str());
    std::printf(T("account:       %s"), profile::registrationStateName(before.registration));
    if (!before.user_id.empty()) std::printf(T(" (%s, devices %zu)"), before.user_id.c_str(), before.device_count);
    std::printf("\n");
    if (before.safety_code.has_value()) {
        std::printf("%s", T("account fingerprint:\n"));
        printCode(*before.safety_code);
    }
    if (before.settings.relay.empty()) return kExitOk;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    std::printf(T("connection:    %s\n"), device->status().connected ? "open" : "connecting");
    return kExitOk;
}

std::optional<std::string> askCode() { return readLine(T("Code from the phone (6 digits): ")); }

int Program::registerAccount() {
    if (arguments.positional.size() != 1) return usage("register <e-mail>");
    if (device->status().registration == profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apchat status)\n"));
        return kExitFailed;
    }
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const auto sendCode = [&]() -> std::optional<int> {
        const std::optional<std::string> code = askCode();
        if (!code.has_value()) {
            (void)device->cancelRegistration();
            std::fprintf(stderr, "%s", T("error: no code was entered, registration cancelled\n"));
            return kExitFailed;
        }
        const Status sent = device->completeRegistration(*code);
        if (!sent.ok()) return report(T("code from the phone"), sent, kExitFailed);
        return std::nullopt;
    };
    const device::PendingOperation pending = device->status().pending;
    if (pending == device::PendingOperation::RegistrationWaitingCode) {
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else if (pending != device::PendingOperation::RegistrationWaitingEmail) {
        const Status started = device->registerAccount(arguments.positional[0]);
        if (!started.ok()) return report(T("registration"), started, kExitFailed);
    }
    return pump(-1, [&](const device::Event& event) -> std::optional<int> {
        if (const auto* started = std::get_if<device::RegistrationStarted>(&event)) {
            std::printf(T("An e-mail with a link was sent to the address. Registration code: %s\n"
                          "The page from the e-mail must show the same code. Waiting for the e-mail to be confirmed...\n"),
                        started->registration_code.c_str());
        } else if (std::holds_alternative<device::RegistrationEmailConfirmed>(event)) {
            std::printf("%s",
                        T("The e-mail is confirmed. Add the account to the authenticator app in your phone (QR code on the page).\n"));
            return sendCode();
        } else if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
            if (failed->operation == "register_confirm" &&
                device->status().pending == device::PendingOperation::RegistrationWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* completed = std::get_if<device::RegistrationCompleted>(&event)) {
            std::printf(T("Account created: %s\nAccount fingerprint (compared when another device is added):\n"),
                        completed->user_id.c_str());
            printCode(completed->safety_code);
            if (auto svc = openV2Service(); svc.ok()) {
                (void)svc.value()->close();
            }
            return kExitOk;
        } else if (const auto* ended = std::get_if<device::RegistrationEnded>(&event)) {
            std::fprintf(stderr, T("error: registration ended without an account (%s)\n"), ended->reason.c_str());
            return kExitFailed;
        }
        return std::nullopt;
    });
}

int Program::deviceAdd() {
    if (arguments.positional.size() != 1) return usage("device-add <e-mail>");
    if (device->status().registration == profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apchat status)\n"));
        return kExitFailed;
    }
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const auto sendCode = [&]() -> std::optional<int> {
        const std::optional<std::string> code = askCode();
        if (!code.has_value()) {
            std::fprintf(stderr, "%s", T("error: no code was entered\n"));
            return kExitFailed;
        }
        const Status sent = device->confirmDeviceAdd(*code);
        if (!sent.ok()) return report(T("code from the phone"), sent, kExitFailed);
        return std::nullopt;
    };
    const auto comparePairingCode = [&](const secure::Fingerprint& code) -> std::optional<int> {
        std::printf("%s", T("Pairing code - must be the same on the approving computer (apchat approve):\n"));
        printCode(code);
        if (confirm(T("Does the code match on both devices? [y/N]: "))) {
            const Status confirmed = device->confirmPairingCode();
            if (!confirmed.ok()) return report(T("confirmation of the pairing code"), confirmed, kExitFailed);
            std::printf("%s", T("Waiting for approval on a computer of the account...\n"));
            return std::nullopt;
        }
        (void)device->discardDeviceAdd();
        std::fprintf(stderr, "%s", T("Adding cancelled: the pairing code was not confirmed.\n"));
        return kExitFailed;
    };
    const device::DeviceStatus current = device->status();
    if (current.pending == device::PendingOperation::DeviceAddWaitingCode) {
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else if (current.pending == device::PendingOperation::DeviceAddWaitingPairing && current.pairing_code.has_value()) {
        if (const std::optional<int> failed = comparePairingCode(*current.pairing_code)) return *failed;
    } else {
        const Status started = device->requestDeviceAdd(arguments.positional[0]);
        if (!started.ok()) return report(T("adding the device"), started, kExitFailed);
    }
    bool completed = false;
    return pump(-1, [&](const device::Event& event) -> std::optional<int> {
        if (std::holds_alternative<device::DeviceAddStarted>(event)) {
            std::printf("%s",
                        T("The request is at the relay. On a computer of the account run: apchat approve (or approve it in the window)\n"));
            return sendCode();
        }
        if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
            if (failed->operation == "device_add_confirm" &&
                device->status().pending == device::PendingOperation::DeviceAddWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* ready = std::get_if<device::PairingCodeReady>(&event)) {
            return comparePairingCode(ready->pairing_code);
        } else if (const auto* done = std::get_if<device::DeviceAddCompleted>(&event)) {
            std::printf(T("This device is in the account %s. Account fingerprint:\n"), done->user_id.c_str());
            printCode(done->safety_code);
            completed = true;
        } else if (const auto* hello = std::get_if<device::Connected>(&event)) {
            if (completed && hello->registered) {
                if (auto svc = openV2Service(); svc.ok()) {
                    (void)svc.value()->close();
                }
                return kExitOk;
            }
        } else if (const auto* ended = std::get_if<device::DeviceAddEnded>(&event)) {
            std::fprintf(stderr, T("error: adding ended without a result (%s)\n"), ended->reason.c_str());
            return kExitFailed;
        }
        return std::nullopt;
    });
}

int Program::approve() {
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    std::printf("%s", T("Waiting for a request to add a device...\n"));
    const int                    wait_s = arguments.wait_s < 0 ? 600 : arguments.wait_s;
    std::optional<control::Id16> decided;
    bool                         approved = false;
    return pump(wait_s == 0 ? -1 : wait_s * 1000, [&](const device::Event& event) -> std::optional<int> {
        if (const auto* request = std::get_if<device::DeviceAddRequested>(&event)) {
            if (decided.has_value()) return std::nullopt;
            std::printf(T("Device '%s' (%s) from address %s asks to be added to the account.\n"),
                        safeText(request->device_name, " ").c_str(),
                        identity::deviceClassName(request->device_class),
                        safeText(request->client_address, " ").c_str());
            if (request->replaces_device_id.has_value()) {
                std::printf(T("WARNING: it replaces the device of the same name (%s).\n"),
                            hexOf(*request->replaces_device_id).substr(0, 12).c_str());
            }
            std::printf("%s", T("Pairing code - must be the same on the new device:\n"));
            printCode(request->pairing_code);
            approved          = confirm(T("Does the code match and do you want to add the device? [y/N]: "));
            const Status sent = approved ? device->approveDeviceAdd(request->pairing_id)
                                         : device->rejectDeviceAdd(request->pairing_id);
            if (!sent.ok()) return report(T("decision on the request"), sent, kExitFailed);
            decided = request->pairing_id;
        } else if (const auto* resolved = std::get_if<device::DeviceAddResolved>(&event)) {
            if (!decided.has_value() || resolved->pairing_id != *decided) {
                std::printf(T("The request was handled elsewhere in the meantime (%s).\n"), resolved->outcome.c_str());
                return std::nullopt;
            }
            std::printf("%s", resolved->outcome == "approved" ? T("The device has been added to the account.\n")
                                                              : T("The request was rejected.\n"));
            return resolved->outcome == "approved" || !approved ? kExitOk : kExitFailed;
        }
        return std::nullopt;
    });
}

int Program::devices() {
    const int account = requireAccount();
    if (account != kExitOk) return account;
    if (device->status().settings.relay.empty() || connect() != kExitOk) {
        std::printf("%s", T("Devices of the account according to the profile (without a connection to the relay):\n"));
        printDevices(device->devices());
        return device->status().settings.relay.empty() ? kExitOk : kExitConnection;
    }
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(3000);
    for (;;) {
        bool complete = true;
        for (const device::DeviceRecord& record : device->devices()) {
            complete = complete && (record.status_known || record.this_device);
        }
        if (complete || Clock::now() >= deadline) break;
        (void)device->waitEvents(200);
    }
    std::printf(T("Account %s:\n"), device->status().user_id.c_str());
    printDevices(device->devices());
    return kExitOk;
}

int Program::chatCommand() {
    const std::vector<std::string>& positional = arguments.positional;
    if (positional.size() > 1 || (positional.empty() && arguments.have_text)) return usage();
    const bool toggle =
        positional.size() == 1 && !arguments.have_text && (positional[0] == "on" || positional[0] == "off");

    auto svc_res = openV2Service();
    if (!svc_res.ok()) {
        std::fprintf(stderr, T("error: the chat store cannot be opened: %s\n"), errorText(svc_res.error()).c_str());
        return kExitProfile;
    }
    auto svc = svc_res.take();

    if (positional.empty() || toggle) {
        if (toggle) {
            apchat::v2::AppSettingsRecord rec;
            if (auto cur = svc->loadAppSettings(); cur.ok()) rec = cur.value();
            rec.is_sleep = (positional[0] == "off");
            (void)svc->saveAppSettings(rec);
        }
        const auto cur = svc->loadAppSettings();
        const bool on  = !cur.ok() || !cur.value().is_sleep;
        std::printf("%s", on ? T("Chat is on.\n") : T("Chat is off.\n"));
        if (!toggle) {
            if (auto convs = svc->conversations(); convs.ok()) {
                for (const auto& info : convs.value()) {
                    const std::string title =
                        (info.kind == apchat::v2::ConversationKindV2::Self)
                            ? std::string(T("Me (notes)"))
                            : (info.title.empty() ? hexOf(info.conv_id) : safeText(info.title, " "));
                    std::printf(T("%s – unread %llu\n"), title.c_str(),
                                static_cast<unsigned long long>(info.unread_count));
                }
            }
        }
        (void)svc->close();
        return kExitOk;
    }

    const int account = requireAccount();
    if (account != kExitOk) {
        (void)svc->close();
        return account;
    }
    if (positional[0] != "notes") {
        std::fprintf(stderr, T("error: unknown conversation '%s' (so far only: notes)\n"), positional[0].c_str());
        (void)svc->close();
        return kExitFailed;
    }
    auto self_conv = apchat::v2::selfConversationIdV2(svc->selfUserFp());
    if (!self_conv.ok()) {
        (void)svc->close();
        return report(T("chat history"), self_conv.error(), kExitFailed);
    }

    if (arguments.have_text) {
        auto sent = svc->sendText(self_conv.value(), arguments.text);
        if (!sent.ok()) {
            (void)svc->close();
            if (sent.error().code == ErrorCode::InvalidArgument) {
                std::fprintf(stderr, "%s",
                             T("error: the message is empty, too long (at most 8192 bytes) or contains control characters\n"));
            } else {
                std::fprintf(stderr, T("error: the chat cannot send: %s\n"), errorText(sent.error()).c_str());
            }
            return kExitFailed;
        }
        const uint64_t target_seq = sent.value().frame.seq;
        // Close direct device handle so IthacaTransportAdapter can open & pump the profile cleanly.
        const bool has_peers = device->devices().size() > 1;
        device.reset();

        if (!has_peers) {
            (void)svc->close();
            std::printf("%s", T("Not delivered yet; it will be delivered when another device of yours runs apchat.\n"));
            return kExitTimeout;
        }

        apchat::v2::IthacaTransportConfig tcfg;
        tcfg.profile_dir                   = profile_dir;
        tcfg.default_realm                 = std::string(apchat::v2::kApchatDefaultRealm);
        tcfg.create_profile                = false;
        tcfg.log_to_profile                = true;
        tcfg.allow_software_keys_for_tests = useSoftwareTestKeys();
        tcfg.require_service_key_pin       = true;
        tcfg.allow_unverified_tofu         = false;
#if defined(APCHAT_ENABLE_TEST_HOOKS)
        const std::string env_realm = environmentValue("AP_REALM");
        if (!env_realm.empty()) tcfg.default_realm = env_realm;
        const std::string test_root = environmentValue("APSSH_TEST_ROOT_FILE");
        if (!test_root.empty()) {
            std::ifstream              file(util::u8path(test_root), std::ios::binary);
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            if (auto trust = crypto::TlsTrust::testRoot(bytes); trust.ok()) {
                tcfg.transport.trust = trust.take();
            }
        }
#endif
        bool delivered = false;
        auto tr = apchat::v2::IthacaTransportAdapter::open(*svc, std::move(tcfg));
        if (tr.ok() && tr.value()->connect().ok()) {
            const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeoutMs());
            while (!delivered && Clock::now() < deadline) {
                for (const auto& ev : svc->waitEvents(50)) {
                    if (const auto* d = std::get_if<apchat::v2::DeliveryUpdatedEvent>(&ev)) {
                        if (d->conv_id == self_conv.value() && d->have_seq >= target_seq) {
                            delivered = true;
                        }
                    }
                }
            }
            tr.value()->disconnect();
        }
        (void)svc->close();
        if (delivered) {
            std::printf("%s", T("Delivered.\n"));
            return kExitOk;
        }
        std::printf("%s", T("Not delivered yet; it will be delivered when another device of yours runs apchat.\n"));
        return kExitTimeout;
    }

    std::printf("%s", T("Notes across your devices. Type a message and press Enter; end with Ctrl+D (Ctrl+Z on Windows).\n"));
    std::string line;
    while (std::getline(std::cin, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;
        auto sent = svc->sendText(self_conv.value(), line);
        if (!sent.ok()) {
            std::fprintf(stderr, T("error: the chat cannot send: %s\n"), errorText(sent.error()).c_str());
        }
    }
    (void)svc->close();
    return kExitOk;
}

int Program::history() {
    if (arguments.positional.size() != 1) return usage();
    const int account = requireAccount();
    if (account != kExitOk) return account;
    if (arguments.positional[0] != "notes") {
        std::fprintf(stderr, T("error: unknown conversation '%s' (so far only: notes)\n"),
                     arguments.positional[0].c_str());
        return kExitFailed;
    }
    auto svc_res = openV2Service();
    if (!svc_res.ok()) {
        std::fprintf(stderr, T("error: the chat store cannot be opened: %s\n"), errorText(svc_res.error()).c_str());
        return kExitProfile;
    }
    auto svc = svc_res.take();
    auto self_conv = apchat::v2::selfConversationIdV2(svc->selfUserFp());
    if (!self_conv.ok()) {
        (void)svc->close();
        return report(T("chat history"), self_conv.error(), kExitFailed);
    }
    auto page = svc->historyPage(self_conv.value(), static_cast<size_t>(arguments.limit));
    if (!page.ok()) {
        (void)svc->close();
        return report(T("chat history"), page.error(), kExitFailed);
    }
    for (auto it = page.value().messages.rbegin(); it != page.value().messages.rend(); ++it) {
        const std::string txt = extractV2MessageText(it->frame);
        std::printf("[%s] %s: %s\n",
                    clockOf(it->frame.sent_at_ms).c_str(),
                    authorOf(it->frame.origin_device_id).c_str(),
                    safeText(txt, "        ").c_str());
    }
    (void)svc->close();
    return kExitOk;
}

int runNativeWindow(const Arguments& arguments, const char* argv0) {
    if (!arguments.positional.empty()) {
        return usage("window | gui [--no-connect]");
    }
#if defined(APCHAT_HAS_GUI) && APCHAT_HAS_GUI
    apchat::app::ChatGuiConfig cfg;
    cfg.profile_dir         = arguments.profile.empty() ? defaultProfile() : arguments.profile;
    cfg.primary_relay       = arguments.relay;
    cfg.secondary_relay     = arguments.secondary_relay;
    cfg.primary_pin_hex     = arguments.pin_hex;
    cfg.device_name         = arguments.name;
    cfg.language            = arguments.language;
    cfg.no_connect          = arguments.no_connect;
    cfg.allow_software_keys = useSoftwareTestKeys();

    std::vector<std::string> owned_args;
    owned_args.push_back(argv0 != nullptr ? argv0 : "apchat");
    if (arguments.gui_hidden) {
        owned_args.emplace_back("--hidden");
    }
    if (!arguments.gui_frames.empty()) {
        owned_args.emplace_back("--frames");
        owned_args.emplace_back(arguments.gui_frames);
    }
    if (!arguments.gui_screenshot.empty()) {
        owned_args.emplace_back("--screenshot");
        owned_args.emplace_back(arguments.gui_screenshot);
    }
    std::vector<char*> gui_argv;
    gui_argv.reserve(owned_args.size() + 1);
    for (auto& s : owned_args) gui_argv.push_back(s.data());
    gui_argv.push_back(nullptr);

    return apchat::app::runChatGuiWindow(cfg, static_cast<int>(owned_args.size()), gui_argv.data());
#else
    (void)argv0;
    return report(T("the interface cannot start"),
                  makeError(ErrorCode::Unsupported, "apchat was built without desktop GUI (APCHAT_WITH_GUI=OFF)"),
                  kExitFailed);
#endif
}

int run(int argc, char** argv);

}  // namespace

int main(int argc, char** argv) {
    const int result = run(argc, argv);
    g_finished.store(true);
#if defined(_WIN32)
    if (result != kExitOk && !g_interrupted.load() && ownConsole()) {
        std::printf("%s", T("Press Enter to close this window.\n"));
        (void)std::getchar();
    }
#endif
    return result;
}

namespace {

int run(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);
#endif
    registerCzech();
    for (int index = 1; index + 1 < argc; ++index) {
        if (std::string(argv[index]) == "--lang") useLanguage(argv[index + 1]);
    }
    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "--") break;
        if (argument == "--help" || argument == "-h" || argument == "help") {
            usage();
            return kExitOk;
        }
    }
    Program program;
    if (!parseArguments(argc, argv, program.arguments)) return kExitUsage;
    const std::string& command = program.arguments.command;
    if (command == "window" || command == "gui") {
        return runNativeWindow(program.arguments, argc > 0 ? argv[0] : "apchat");
    }
    const bool known = command == "status" || command == "register" || command == "device-add" ||
                       command == "approve" || command == "devices" || command == "chat" || command == "history";
    if (!known) return usage(formatted(T("unknown command: %s"), command));
    const int opened = program.open();
    if (opened != kExitOk) return opened;
    int result = kExitUsage;
    if (command == "status") result = program.status();
    else if (command == "register") result = program.registerAccount();
    else if (command == "device-add") result = program.deviceAdd();
    else if (command == "approve") result = program.approve();
    else if (command == "devices") result = program.devices();
    else if (command == "chat") result = program.chatCommand();
    else if (command == "history") result = program.history();
    program.device.reset();
    return result;
}

}  // namespace
