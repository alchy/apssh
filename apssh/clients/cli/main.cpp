// @component apssh_cli
// @purpose   Radkovy program apssh: cely prubeh zarizeni proti skutecnemu relay nad fasadou ap_device - pruvodce setup, stav, registrace, pridani a schvaleni zarizeni, seznam, prejmenovani, odvolani, naslouchani vzdalenemu pristupu, prikaz na jinem zarizeni (exec, shell) a nativni desktopove okno (gui).
// @depends   core, util, crypto, net, process, gui, view, ap_secure, ap_identity, ap_transport, ap_device, apssh_access, apssh_gui
// @thread    main
//
// Pouziti:
//   apssh [volby] <prikaz> [argumenty]
//
// Prikazy:
//   setup                          interaktivni 4krokovy pruvodce nastavenim brany a uctu
//   status                         profil, ucet, pripnuty klic sluzby a (je-li zadan relay) stav spojeni
//   register <e-mail>              zalozi ucet (prvni zarizeni); kod z telefonu se cte z klavesnice
//   device-add <e-mail>            prida toto zarizeni k uctu; kod z telefonu a potvrzeni parovaciho kodu z klavesnice
//   approve                        ceka na zadost jineho zarizeni a po potvrzeni parovaciho kodu ji schvali
//   devices                        zarizeni uctu a jejich stav
//   rename <zarizeni> <jmeno>      nove jmeno zarizeni v uctu
//   revoke <zarizeni>              odvola zarizeni z uctu (pta se na potvrzeni)
//   listen [--allow-exec]          prijima relace vzdaleneho pristupu zarizeni uctu
//   route [pocitac]                routery na ceste k relay (nebo k pocitaci) s adresou, jmenem a odezvou
//   shell <zarizeni>               interaktivni terminal na zarizeni uctu jako ssh (protejsek: listen --allow-exec nebo gui)
//   exec <zarizeni> -- <prikaz>    vykona prikaz na zarizeni uctu (protejsek: apssh listen --allow-exec);
//                                  vystup prikazu jde na stdout / stderr, navratovy kod je kod prikazu
//   gui [--no-connect]             nativni desktopove okno nad ithaca::gui
//   reset-account                  smaze ucet z profilu (identita zarizeni zustava; pta se na potvrzeni)
//   forget-service-key             zapomene pripnuty klic sluzby relay (jen profil bez uctu)
//
// Volby:
//   --profile <slozka>       slozka profilu (jinak <ITHACA_CONFIG_DIR>/apssh, jinak <vychozi slozka uzivatele>/apssh)
//   --direct auto|off        prima cesta mezi zarizenimi (UDP); vychozi auto; ulozi se
//   --proxy <p>              HTTP proxy k relay: auto (vychozi), none, http://[uzivatel@]host:port; ulozi se
//   --relay <jmeno>          adresa relay, napr. relay.example.test nebo relay.example.test:8443; ulozi se do profilu
//   --service-key <64-hex>   volitelny 64-hex X25519 pin klice sluzby brany (jinak automaticky DNS TXT _ap.<FQDN>)
//   --realm <realm>          realm (v produkci uzamceno na "apssh")
//   --name <jmeno>           jmeno tohoto zarizeni (jen dokud nema ucet); ulozi se do profilu
//   --lang <en|cs>           jazyk textu programu i rozhrani gui; ulozi se do profilu
//   --timeout <s>            mez jednoho kroku se siti (vychozi 30)
//   --wait <s>               jak dlouho approve / listen cekaji na zadost (vychozi: approve 600, listen bez meze)
//   --once                   listen: skonci po prvni relaci
//   --yes                    revoke / reset-account: neptat se na potvrzeni
//   --allow-exec             listen: povoli vzdalene prikazy (vychozi: zakazano)
//   --end-access             exec: po prikazu zrusi na cili povoleni tohoto zarizeni (priste znovu heslo)
//   --no-connect             gui: po startu se nepripojovat k relay
#include "console.h"

#include <ithaca/ap/device/device.h>
#include <ithaca/ap/device/punch.h>
#include <ithaca/ap/device/route_share.h>
#include <ithaca/ap/identity/device_list.h>
#include <ithaca/ap/secure/fingerprint.h>
#include <ithaca/ap/transport/relay_address.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/platform_device_keys.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/tls.h>
#include <ithaca/net/route.h>
#include <ithaca/util/config_dir.h>
#include <ithaca/util/i18n.h>
#include <ithaca/util/utf8_path.h>

#if defined(APSSH_WITH_GUI)
#  include <ithaca/apssh/gui/gui_app.h>
#  include <ithaca/gui/app.h>
#endif
#if defined(APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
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
#  include <fcntl.h>
#  include <io.h>
#  include <windows.h>
#else
#  include <termios.h>
#  include <unistd.h>
#endif

using namespace ithaca;
using namespace ithaca::apssh;

namespace {

constexpr int kExitOk = 0;
constexpr int kExitFailed = 1;
constexpr int kExitUsage = 2;
constexpr int kExitConnection = 3;
constexpr int kExitProfile = 4;
constexpr int kExitTimeout = 5;
constexpr int kExitExecFailed = 255;   // exec: prikaz se nevykonal (jako ssh)

constexpr const char* kApsshRealm = "apssh";
constexpr const char* kKeystoreServiceName = "com.autumnpartials.apssh";
constexpr const char* kRemoteApplication = "apssh";   // relace vzdaleneho pristupu (access::kApplication)
#if defined(APSSH_ENABLE_TEST_HOOKS)
constexpr const char* kApplication = "apsshtest";
constexpr size_t      kSendChunk = 64 * 1024;
#endif

using Clock = std::chrono::steady_clock;

int signalExitCode() noexcept {
    const int sig = apssh_cli::stopSignal();
    return sig > 0 ? (128 + sig) : kExitFailed;
}

// ---- Jazyk -------------------------------------------------------------------------------------------

// Text pro uzivatele: anglictina je klic (util::i18n), cestinu vrati tr() po setLang(Cz).
const char* T(const char* en) { return util::i18n::tr(en); }

#if defined(APSSH_ENABLE_TEST_HOOKS)
constexpr const char* kUsageEn =
    "usage: apssh [--profile <folder>] [--relay <name>] [--service-key <64-hex>] [--realm <realm>] [--name <name>]\n"
    "             [--lang en|cs] [--proxy <p>] [--direct auto|off] [--timeout <s>] [--wait <s>] <command> [arguments]\n"
    "commands:\n"
    "  setup                           interactive step-by-step setup wizard (gateway, account, TOTP, summary)\n"
    "  status                          profile, account and connection state\n"
    "  register <e-mail>               create an account (first device)\n"
    "  device-add <e-mail>             add this device to an account\n"
    "  approve                         approve the request of another device\n"
    "  devices                         devices of the account\n"
    "  rename <device> <name>          new name of a device\n"
    "  revoke <device> [--yes]         revoke a device from the account\n"
    "  connect <device> --size N | --send <file> | --echo\n"
    "  listen [--once] [--allow-exec]  accept sessions and send data back (echo); with --allow-exec also commands (asks for an access password)\n"
    "  exec <device> [--end-access] -- <command>   run a command on a device of the account\n"
    "  shell <device>                  interactive terminal on a device of the account (end with exit or ~.)\n"
    "  gui [--no-connect] [--hidden] [--frames N] [--screenshot <file>]   native desktop window\n"
    "  reset-account [--yes]           delete the account from the profile\n"
    "  delete-keys [--yes]             permanently delete the profile's device keys from the OS keystore\n"
    "  route [host]                    routers on the way to the relay (or to the given host)\n"
    "  route --device <device>         relay route and direct (P2P) path to a device of the account\n"
    "  punch <device>                  test whether a direct path (UDP through NAT) to the device works\n"
    "  forget-service-key              forget the pinned service key of the relay\n";

constexpr const char* kUsageCs =
    "použití: apssh [--profile <složka>] [--relay <jméno>] [--service-key <64-hex>] [--realm <realm>] [--name <jméno>]\n"
    "               [--lang en|cs] [--proxy <p>] [--direct auto|off] [--timeout <s>] [--wait <s>] <příkaz> [argumenty]\n"
    "příkazy:\n"
    "  setup                           interaktivní průvodce nastavením krok za krokem (brána, účet, TOTP, souhrn)\n"
    "  status                          profil, účet a stav spojení\n"
    "  register <e-mail>               založí účet (první zařízení)\n"
    "  device-add <e-mail>             přidá toto zařízení k účtu\n"
    "  approve                         schválí žádost jiného zařízení\n"
    "  devices                         zařízení účtu\n"
    "  rename <zařízení> <jméno>       nové jméno zařízení\n"
    "  revoke <zařízení> [--yes]       odvolá zařízení z účtu\n"
    "  connect <zařízení> --size N | --send <soubor> | --echo\n"
    "  listen [--once] [--allow-exec]  přijímá relace a vrací data (echo); s --allow-exec i příkazy (zeptá se na přístupové heslo)\n"
    "  exec <zařízení> [--end-access] -- <příkaz>   vykoná příkaz na zařízení účtu\n"
    "  shell <zařízení>                interaktivní terminál na zařízení účtu (konec: exit nebo ~.)\n"
    "  gui [--no-connect] [--hidden] [--frames N] [--screenshot <soubor>]   nativní desktopové okno\n"
    "  reset-account [--yes]           smaže účet z profilu\n"
    "  delete-keys [--yes]             trvale smaže klíče zařízení profilu z úložiště OS\n"
    "  route [počítač]                 routery na cestě k relay (nebo k zadanému počítači)\n"
    "  route --device <zařízení>       cesta přes relay i přímá (P2P) cesta k zařízení účtu\n"
    "  punch <zařízení>                vyzkouší, jestli funguje přímá cesta (UDP přes NAT) k zařízení\n"
    "  forget-service-key              zapomene připnutý klíč služby relay\n";
#else
constexpr const char* kUsageEn =
    "usage: apssh [--profile <folder>] [--relay <name>] [--service-key <64-hex>] [--realm apssh] [--name <name>]\n"
    "             [--lang en|cs] [--proxy <p>] [--direct auto|off] [--timeout <s>] [--wait <s>] <command> [arguments]\n"
    "commands:\n"
    "  setup                           interactive step-by-step setup wizard (gateway, account, TOTP, summary)\n"
    "  status                          profile, account and connection state\n"
    "  register <e-mail>               create an account (first device)\n"
    "  device-add <e-mail>             add this device to an account\n"
    "  approve                         approve the request of another device\n"
    "  devices                         devices of the account\n"
    "  rename <device> <name>          new name of a device\n"
    "  revoke <device> [--yes]         revoke a device from the account\n"
    "  listen [--allow-exec]           accept authenticated remote access sessions (with --allow-exec allows commands after access password)\n"
    "  exec <device> [--end-access] -- <command>   run a command on a device of the account\n"
    "  shell <device>                  interactive terminal on a device of the account (end with exit or ~.)\n"
    "  gui [--no-connect]              native desktop window\n"
    "  reset-account [--yes]           delete the account from the profile\n"
    "  delete-keys [--yes]             permanently delete the profile's device keys from the OS keystore\n"
    "  route [host]                    routers on the way to the relay (or to the given host)\n"
    "  route --device <device>         relay route and direct (P2P) path to a device of the account\n"
    "  punch <device>                  test whether a direct path (UDP through NAT) to the device works\n"
    "  forget-service-key              forget the pinned service key of the relay\n";

constexpr const char* kUsageCs =
    "použití: apssh [--profile <složka>] [--relay <jméno>] [--service-key <64-hex>] [--realm apssh] [--name <jméno>]\n"
    "               [--lang en|cs] [--proxy <p>] [--direct auto|off] [--timeout <s>] [--wait <s>] <příkaz> [argumenty]\n"
    "příkazy:\n"
    "  setup                           interaktivní průvodce nastavením krok za krokem (brána, účet, TOTP, souhrn)\n"
    "  status                          profil, účet a stav spojení\n"
    "  register <e-mail>               založí účet (první zařízení)\n"
    "  device-add <e-mail>             přidá toto zařízení k účtu\n"
    "  approve                         schválí žádost jiného zařízení\n"
    "  devices                         zařízení účtu\n"
    "  rename <zařízení> <jméno>       nové jméno zařízení\n"
    "  revoke <zařízení> [--yes]       odvolá zařízení z účtu\n"
    "  listen [--allow-exec]           přijímá ověřené relace vzdáleného přístupu (s --allow-exec povolí příkazy po zadání přístupového hesla)\n"
    "  exec <zařízení> [--end-access] -- <příkaz>   vykoná příkaz na zařízení účtu\n"
    "  shell <zařízení>                interaktivní terminál na zařízení účtu (konec: exit nebo ~.)\n"
    "  gui [--no-connect]              nativní desktopové okno\n"
    "  reset-account [--yes]           smaže účet z profilu\n"
    "  delete-keys [--yes]             trvale smaže klíče zařízení profilu z úložiště OS\n"
    "  route [počítač]                 routery na cestě k relay (nebo k zadanému počítači)\n"
    "  route --device <zařízení>       cesta přes relay i přímá (P2P) cesta k zařízení účtu\n"
    "  punch <zařízení>                vyzkouší, jestli funguje přímá cesta (UDP přes NAT) k zařízení\n"
    "  forget-service-key              zapomene připnutý klíč služby relay\n";
#endif

// Ceske texty programu. Klic musi byt PRESNE anglicky text z kodu (vcetne \n a %s); chybejici
// preklad zustane anglicky.
constexpr std::pair<const char*, const char*> kCzech[] = {
    {"error: %s\n", "chyba: %s\n"},
    {"error: %s: %s\n", "chyba: %s: %s\n"},
    {kUsageEn, kUsageCs},
    {"wrong option or its value: %s", "špatná volba nebo její hodnota: %s"},
    {"unknown command: %s", "neznámý příkaz: %s"},
    {"--lang must be en or cs", "--lang musí být en nebo cs"},
    {"--service-key must be 64 non-zero hex characters (32-byte X25519 public key)",
     "--service-key musí být 64 nenulových hex znaků (32bajtový veřejný klíč X25519)"},
    {"--realm is locked to 'apssh'", "--realm je uzamčen na 'apssh'"},
#if defined(APSSH_ENABLE_TEST_HOOKS)
    {"WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n",
     "POZOR: APSSH_TEST_ROOT_FILE – certifikát relay se ověřuje testovacím kořenem, ne úložištěm systému\n"},
#endif
    {"the profile cannot be opened", "profil nejde otevřít"},
    {"the profile is open in another process (is apssh already running on the same folder?)",
     "profil má otevřený jiný proces (běží už apssh nad stejnou složkou?)"},
    {"option --%s", "volba --%s"},
    {"error: the relay did not prove itself with the expected key or certificate - the connection was refused\n",
     "chyba: relay se neprokázal očekávaným klíčem nebo certifikátem – spojení bylo odmítnuto\n"},
    {"connection to the relay", "spojení s relay"},
    {"error: timed out\n", "chyba: vypršel čas\n"},
    {"error: the relay refused operation %s: %s", "chyba: relay odmítl operaci %s: %s"},
    {" (try again in %u s)", " (zkuste znovu za %u s)"},
    {"error: the change cannot be stored in the profile (%s): %s\n", "chyba: změnu nejde uložit do profilu (%s): %s\n"},
    {"the relay does not know this device in the account (it was revoked or the account was created again)\n",
     "relay toto zařízení v účtu nezná (bylo odvoláno nebo byl účet založen znovu)\n"},
    {"error: the connection to the relay ended (%s)\n", "chyba: spojení s relay skončilo (%s)\n"},
    {"error: device '%s' is not in the account (see apssh devices)\n", "chyba: zařízení '%s' v účtu není (viz apssh devices)\n"},
    {"error: prefix '%s' matches more devices\n", "chyba: začátek '%s' odpovídá více zařízením\n"},
    {"error: this device has no account (apssh register or apssh device-add)\n",
     "chyba: toto zařízení nemá účet (apssh register nebo apssh device-add)\n"},
    {"  (this device)", "  (toto zařízení)"},
    {"connecting", "navazuje se"},
    {"open", "otevřené"},
    {"waiting for the next attempt", "čeká na další pokus"},
    {"stopped", "zastavené"},
    {"profile:       %s\n", "profil:        %s\n"},
    {"version:       %s\n", "verze:         %s\n"},
    {"device:        %s (%s, %s)\n", "zařízení:      %s (%s, %s)\n"},
    {"device_id:     %s\n", "device_id:     %s\n"},
    {"keys:          %s\n", "klíče:         %s\n"},
    {"relay:         %s (realm %s)\n", "relay:         %s (realm %s)\n"},
    {"(not set)", "(nezadán)"},
    {"service key:   pinned for %s, fingerprint:\n", "klíč služby:   připnutý pro %s, otisk:\n"},
    {"service key:   not pinned yet\n", "klíč služby:   zatím nepřipnutý\n"},
    {"account:       %s", "účet:          %s"},
    {" (%s, list version %u, devices %zu)", " (%s, seznam verze %u, zařízení %zu)"},
    {"account fingerprint:\n", "otisk účtu:\n"},
    {"connection:    %s, the relay %s\n", "spojení:       %s, relay %s\n"},
    {"knows this device as a member of the account", "zná toto zařízení jako člena účtu"},
    {"does not know this device (unregistered)", "toto zařízení nezná (neregistrované)"},
    {"in progress:   %s\n", "rozpracováno:  %s\n"},
    {"Code from the phone (6 digits): ", "Kód z telefonu (6 číslic): "},
    {"error: this device already has an account (apssh status)\n", "chyba: toto zařízení už účet má (apssh status)\n"},
    {"error: no code was entered, registration cancelled\n", "chyba: kód nebyl zadán, registrace zrušena\n"},
    {"code from the phone", "kód z telefonu"},
    {"Registration is already running: confirm the link in the e-mail.\n", "Registrace už běží: potvrďte odkaz v e-mailu.\n"},
    {"Registration is already running: the e-mail is confirmed.\n", "Registrace už běží: e-mail je potvrzený.\n"},
    {"registration", "registrace"},
    {"An e-mail with a link was sent to the address. Registration code: %s\n"
     "The page from the e-mail must show the same code. Waiting for the e-mail to be confirmed...\n",
     "Na zadanou adresu odešel e-mail s odkazem. Kód registrace: %s\n"
     "Stránka z e-mailu musí ukázat stejný kód. Čekám na potvrzení e-mailu…\n"},
    {"The e-mail is confirmed. Add the account to the authenticator app in your phone (QR code on the page).\n",
     "E-mail je potvrzený. Přidejte účet do aplikace v telefonu (kód QR na stránce).\n"},
    {"The code did not pass (%s). Try again.\n", "Kód neprošel (%s). Zkuste to znovu.\n"},
    {"Account created: %s\nAccount fingerprint (compared when another device is added):\n",
     "Účet je založen: %s\nOtisk účtu (porovnává se při přidání dalšího zařízení):\n"},
    {"error: registration ended without an account (%s)\n", "chyba: registrace skončila bez účtu (%s)\n"},
    {"error: no code was entered\n", "chyba: kód nebyl zadán\n"},
    {"Pairing code - must be the same on the approving computer (apssh approve):\n",
     "Párovací kód – musí být stejný na schvalujícím počítači (apssh approve):\n"},
    {"Does the code match on both devices? [y/N]: ", "Souhlasí kód na obou zařízeních? [a/N]: "},
    {"confirmation of the pairing code", "potvrzení párovacího kódu"},
    {"Waiting for approval on a computer of the account...\n", "Čekám na schválení na počítači účtu…\n"},
    {"Adding cancelled: the pairing code was not confirmed.\n", "Přidání zrušeno: párovací kód nebyl potvrzen.\n"},
    {"Adding is already running.\n", "Přidání už běží.\n"},
    {"adding the device", "přidání zařízení"},
    {"The request is at the relay. On a computer of the account run: apssh approve\n",
     "Žádost je u relay. Na počítači účtu spusťte: apssh approve\n"},
    {"This device is in the account %s. Account fingerprint:\n", "Zařízení je v účtu %s. Otisk účtu:\n"},
    {"error: adding ended without a result (%s)\n", "chyba: přidání skončilo bez výsledku (%s)\n"},
    {"Waiting for a request to add a device...\n", "Čekám na žádost o přidání zařízení…\n"},
    {"Device '%s' (%s) from address %s asks to be added to the account.\n", "Zařízení '%s' (%s) z adresy %s žádá o přidání do účtu.\n"},
    {"WARNING: it replaces the device of the same name (%s).\n", "POZOR: nahradí zařízení stejného jména (%s).\n"},
    {"Pairing code - must be the same on the new device:\n", "Párovací kód – musí být stejný na novém zařízení:\n"},
    {"Does the code match and do you want to add the device? [y/N]: ", "Souhlasí kód a chcete zařízení přidat? [a/N]: "},
    {"decision on the request", "rozhodnutí o žádosti"},
    {"The request was handled elsewhere in the meantime (%s).\n", "Žádost byla mezitím vyřízena jinde (%s).\n"},
    {"The device has been added to the account.\n", "Zařízení bylo přidáno do účtu.\n"},
    {"The request was rejected.\n", "Žádost byla odmítnuta.\n"},
    {"Devices of the account according to the profile (without a connection to the relay):\n",
     "Zařízení účtu podle profilu (bez spojení s relay):\n"},
    {"Account %s, list version %u:\n", "Účet %s, seznam verze %u:\n"},
    {"revoke <device>", "revoke <zařízení>"},
    {"rename <device> <new name>", "rename <zařízení> <nové jméno>"},
    {"Device '%s' (%s) will lose access to the account.\n", "Zařízení '%s' (%s) přijde o přístup k účtu.\n"},
    {"Really revoke? [y/N]: ", "Opravdu odvolat? [a/N]: "},
    {"Revocation cancelled.\n", "Odvolání zrušeno.\n"},
    {"revocation", "odvolání"},
    {"renaming", "přejmenování"},
    {"Device '%s' has been revoked (list version %u).\n", "Zařízení '%s' bylo odvoláno (seznam verze %u).\n"},
    {"Device '%s' has a new name (list version %u).\n", "Zařízení '%s' má nové jméno (seznam verze %u).\n"},
#if defined(APSSH_ENABLE_TEST_HOOKS)
    {"connect <device> --size N | --send <file> | --echo", "connect <zařízení> --size N | --send <soubor> | --echo"},
    {"error: file '%s' cannot be read\n", "chyba: soubor '%s' nejde číst\n"},
    {"connection to the device", "spojení se zařízením"},
    {"verification of the peer", "ověření protějšku"},
    {"The session with '%s' is open (peer verified, %.2f s).\n", "Relace s '%s' je otevřená (protějšek ověřen, %.2f s).\n"},
    {"sending", "odeslání"},
    {"error: the peer did not answer\n", "chyba: protějšek neodpověděl\n"},
    {"error: %zu of %zu B came back%s\n", "chyba: vrátilo se %zu z %zu B%s\n"},
    {", the data differ", ", data se liší"},
    {"Sent and received back %zu B, the data match. Time %.2f s, %.2f MiB/s in each direction.\n",
     "Odesláno a přijato zpět %zu B, data souhlasí. Čas %.2f s, %.2f MiB/s každým směrem.\n"},
    {"The session from '%s' did not open: %s\n", "Relace od '%s' se neotevřela: %s\n"},
    {"The session from '%s' ended: returned %llu B.\n", "Relace od '%s' skončila: vráceno %llu B.\n"},
#endif
    {"Listening as '%s'. Quit: Ctrl+C.\n", "Naslouchám jako '%s'. Ukončení: Ctrl+C.\n"},
    {"remote access service", "služba vzdáleného přístupu"},
    {"Remote commands are ALLOWED: they run under the account '%s'; a calling device enters your access password the first time.\n",
     "Vzdálené příkazy jsou POVOLENÉ: vykonávají se pod účtem '%s'; volající zařízení zadá poprvé tvé přístupové heslo.\n"},
    {"Access password other devices must enter to run commands here (not the system password, at least 8 characters): ",
     "Přístupové heslo, které budou ostatní zařízení zadávat před spuštěním příkazu (ne heslo do systému, aspoň 8 znaků): "},
    {"Repeat the access password: ", "Přístupové heslo znovu: "},
    {"Access password for this computer (the web page and your other devices will ask for it; not the system password, at least 8 characters): ",
     "Přístupové heslo k tomuto počítači (bude ho chtít webová stránka i tvá další zařízení; ne heslo do systému, aspoň 8 znaků): "},
    {"error: the two passwords differ or are shorter than 8 characters\n", "chyba: hesla se liší nebo jsou kratší než 8 znaků\n"},
    {"SSH host key: %s\n", "Klíč hostitele SSH: %s\n"},
    {"WARNING: the account password cannot be verified on this system (verifier '%s') - remote commands will be refused\n",
     "POZOR: heslo účtu na tomto systému nejde ověřit (ověřovač '%s') – vzdálené příkazy budou odmítnuty\n"},
    {"error: this program is built without SSH (APSSH_WITH_SSH) - it cannot run remote commands\n",
     "chyba: tento program je sestaven bez SSH (APSSH_WITH_SSH) – vzdálené příkazy neumí\n"},
    {"error: no session came\n", "chyba: žádná relace nepřišla\n"},
    {"Incoming session from '%s' (%s).\n", "Příchozí relace od '%s' (%s).\n"},
    {"error: the remote access session cannot be served: %s\n", "chyba: relaci vzdáleného přístupu nejde obsloužit: %s\n"},
    {"Remote command refused (listen runs without --allow-exec).\n", "Vzdálený příkaz odmítnut (listen běží bez --allow-exec).\n"},
    {"Remote access session refused.\n", "Relace vzdáleného přístupu odmítnuta.\n"},
    {"Incoming session for unsupported application '%s' refused.\n", "Příchozí relace pro nepodporovanou aplikaci '%s' odmítnuta.\n"},
    {"error: the session cannot be accepted: %s\n", "chyba: relaci nejde přijmout: %s\n"},
    {"Connection to the relay: %s (%s)\n", "Spojení s relay: %s (%s)\n"},
    {"exec <device> [--end-access] -- <command>", "exec <zařízení> [--end-access] -- <příkaz>"},
    {"The password does not match.\n", "Heslo nesouhlasí.\n"},
    {"error: device '%s' does not allow remote commands (on the target: apssh listen --allow-exec)\n",
     "chyba: zařízení '%s' vzdálené příkazy nepovoluje (na cíli: apssh listen --allow-exec)\n"},
    {"error: the target wants the account password and none was entered\n", "chyba: cíl chce heslo účtu a žádné nebylo zadáno\n"},
    {"error: the password does not match\n", "chyba: heslo nesouhlasí\n"},
    {"error: too many wrong passwords - this device is blocked on the target for %s more s\n",
     "chyba: příliš mnoho špatných hesel – toto zařízení je na cíli blokováno ještě %s s\n"},
    {"error: the target cannot verify the account password (the password verifier of the operating system is missing)\n",
     "chyba: cíl neumí ověřit heslo účtu (chybí ověřovač hesla operačního systému)\n"},
    {"error: the target did not prove itself in SSH with the key that sent the verified session - the connection was refused\n",
     "chyba: cíl se v SSH neprokázal klíčem, který poslal ověřenou relaci – spojení bylo odmítnuto\n"},
    {"error: connection to device '%s': %s\n", "chyba: spojení se zařízením '%s': %s\n"},
    {"error: the access grant on the target could not be ended: %s\n", "chyba: povolení na cíli se nepodařilo zrušit: %s\n"},
    {"error: command on device '%s': %s\n", "chyba: příkaz na zařízení '%s': %s\n"},
    {"error: the target did not send the exit status of the command%s%s\n", "chyba: cíl neposlal návratový kód příkazu%s%s\n"},
    {" - signal ", " – signál "},
    {"The profile has no account.\n", "Profil žádný účet nemá.\n"},
    {"The profile will lose the account (user key and device list); the other devices of the account will keep it in their list.\n",
     "Profil přijde o účet (uživatelský klíč a seznam zařízení); ostatní zařízení účtu ho budou dál vést v seznamu.\n"},
    {"Really delete the account from the profile? [y/N]: ", "Opravdu smazat účet z profilu? [a/N]: "},
    {"deleting the account", "smazání účtu"},
    {"The account has been deleted from the profile.\n", "Účet je z profilu smazán.\n"},
    {"service key", "klíč služby"},
    {"The pinned service key is forgotten; the next connection pins the key the relay shows.\n",
     "Připnutý klíč služby je zapomenut; příští spojení připne klíč, který relay ukáže.\n"},
#if defined(APSSH_ENABLE_TEST_HOOKS)
    {"WARNING: APSSH_TEST_ACCESS_PASSWORD - passwords of commands from my devices are verified by a TEST verifier, not the system (tests only)\n",
     "varování: APSSH_TEST_ACCESS_PASSWORD – hesla příkazů z mých zařízení ověřuje TESTOVACÍ ověřovač, ne systém (jen pro testy)\n"},
#endif
    {"shell <device>", "shell <zařízení>"},
    {"route [host]", "route [počítač]"},
    {"route [host] | route --device <device>", "route [počítač] | route --device <zařízení>"},
    {"Relay route (%s):\n", "Cesta přes relay (%s):\n"},
    {"Direct path (P2P) to %s:\n", "Přímá cesta (P2P) k %s:\n"},
    {"  path: direct (%s, %u ms)\n", "  cesta: napřímo (%s, %u ms)\n"},
    {"  path: relay (direct path unavailable)\n", "  cesta: přes relay (přímá cesta nefunguje)\n"},
    {"  path: relay (%s)\n", "  cesta: přes relay (%s)\n"},
    {"punch <device>", "punch <zařízení>"},
    {"testing the direct path to %s, this takes about 15 s ...\n", "zkouším přímou cestu k %s, trvá to asi 15 s ...\n"},
    {"error: direct path test: %s\n", "chyba: zkouška přímé cesty: %s\n"},
    {"this computer:  %s\n", "tento počítač:  %s\n"},
    {"other computer: %s\n", "druhý počítač:  %s\n"},
    {"the relay did not answer on UDP 3478: the outside address here is unknown\n",
     "relay na UDP 3478 neodpověděl: vnější adresa tohoto počítače není známá\n"},
    {"direct path WORKS: %s, answer in %u ms (sent %u, received %u)\n", "přímá cesta FUNGUJE: %s, odezva %u ms (odesláno %u, přijato %u)\n"},
    {"direct path does NOT work (sent %u, received %u%s)\n", "přímá cesta NEFUNGUJE (odesláno %u, přijato %u%s)\n"},
    {", their packets arrive here, ours do not arrive there", ", jejich pakety sem chodí, naše tam nedojdou"},
    {"error: terminal on device '%s': %s\n", "chyba: terminál na zařízení '%s': %s\n"},
    {"\nDisconnected.\n", "\nOdpojeno.\n"},
    {"Password for the HTTP proxy: ", "Heslo k HTTP proxy: "},
    {"Path of the data: %s.\n", "Cesta dat: %s.\n"},
    {"Why not direct: %s (%s).\n", "Proč ne přímo: %s (%s).\n"},
    {"the direct path is switched off in the settings", "přímá cesta je v nastavení vypnutá"},
    {"an earlier direct attempt to this computer failed a short time ago and is not repeated yet",
     "předchozí pokus o přímou cestu k tomuto počítači před chvílí selhal a zatím se neopakuje"},
    {"another direct attempt to this computer is running", "k tomuto počítači právě běží jiný pokus o přímou cestu"},
    {"the other computer refused or did not answer the helper request for the direct path",
     "druhý počítač odmítl pomocný požadavek na přímou cestu, nebo na něj neodpověděl"},
    {"the helper session for the direct path did not open in time", "pomocná relace pro přímou cestu se včas neotevřela"},
    {"the other computer did not answer the offer of the direct path in time (older version?)",
     "druhý počítač včas neodpověděl na nabídku přímé cesty (starší verze?)"},
    {"the other computer offered no network address for the direct path", "druhý počítač nenabídl pro přímou cestu žádnou adresu"},
    {"no packet got through on the direct path (firewall, NAT or isolated Wi-Fi?)",
     "po přímé cestě neprošel žádný paket (firewall, NAT nebo izolovaná Wi-Fi?)"},
    {"the direct path could not be started on this computer", "přímou cestu se na tomto počítači nepodařilo rozjet"},
    {"the direct attempt was cancelled", "pokus o přímou cestu byl zrušen"},
    {"the other computer did not offer a direct path, or it was not found in time",
     "druhý počítač přímou cestu nenabídl, nebo se nenašla včas"},
    {"the first data arrived over the relay", "první data přišla přes relay"},
    {"The connection goes through the proxy %s.\n", "Spojení jde přes proxy %s.\n"},
    {"error: the relay is not set (apssh --relay <name> ...) - give a host: apssh route <host>\n",
     "chyba: relay není nastaven (apssh --relay <jméno> ...) - zadej počítač: apssh route <počítač>\n"},
    {"measuring the route to %s, this can take a minute ...\n", "měřím cestu k %s, může to trvat i minutu ...\n"},
    {"error: route to %s: %s\n", "chyba: cesta k %s: %s\n"},
    {"the destination did not answer; routers behind the last line are unknown\n",
     "cíl neodpověděl; routery za posledním řádkem nejsou známé\n"},
    {"the interface service", "služba rozhraní"},
    {"=== Step 1/4: Gateway & DNS TXT verification ===\n", "=== Krok 1/4: Brána a ověření DNS TXT ===\n"},
    {"Gateway FQDN (e.g. relay.example.test): ", "Adresa brány FQDN (např. relay.example.test): "},
    {"error: gateway address is required\n", "chyba: adresa brány je povinná\n"},
    {"Verifying _ap.%s DNS TXT record over DoH and connecting to %s...\n",
     "Ověřuji záznam DNS TXT _ap.%s přes DoH a připojuji se k %s…\n"},
    {"  [%s] %s%s%s\n", "  [%s] %s%s%s\n"},
    {"Gateway verified (pin source: %s).\n", "Brána ověřena (zdroj pinu: %s).\n"},
    {"=== Step 2/4: Account selection ===\n", "=== Krok 2/4: Volba účtu ===\n"},
    {"Account mode - [1] Create new account, [2] Add device to existing account [1/2]: ",
     "Režim účtu – [1] Založit nový účet, [2] Přidat zařízení k existujícímu účtu [1/2]: "},
    {"error: enter 1 (new account) or 2 (existing account)\n", "chyba: zadejte 1 (nový účet) nebo 2 (existující účet)\n"},
    {"Account e-mail: ", "E-mail účtu: "},
    {"error: e-mail address is required\n", "chyba: e-mailová adresa je povinná\n"},
    {"=== Step 3/4: Device name & external authenticator TOTP ===\n",
     "=== Krok 3/4: Jméno zařízení a TOTP z externího autentikátoru ===\n"},
    {"Device name [%s]: ", "Jméno zařízení [%s]: "},
    {"Note: Use an external authenticator app on your phone (APSSH has no built-in TOTP vault).\n",
     "Poznámka: Použijte externí aplikaci autentikátoru v telefonu (APSSH nemá vestavěný TOTP trezor).\n"},
    {"=== Step 4/4: Setup summary ===\n", "=== Krok 4/4: Souhrn nastavení ===\n"},
    {"Setup complete.\n", "Nastavení je dokončeno.\n"},
    {"Really permanently delete the device keys of this profile from the OS keystore? [y/N]: ",
     "Opravdu trvale smazat klíče zařízení tohoto profilu z úložiště systému? [a/N]: "},
    {"deleting device keys", "mazání klíčů zařízení"},
    {"The device keys of the profile have been deleted from the OS keystore.\n",
     "Klíče zařízení profilu byly smazány z úložiště systému.\n"},
};

void registerCzech() {
    for (const auto& [en, cs] : kCzech) util::i18n::add(en, cs);
}

// Jazyk podle klice ("en" | "cs"); jiny klic nic nemeni.
void useLanguage(const std::string& key) {
    if (key == "cs") util::i18n::setLang(util::i18n::Lang::Cz);
    else if (key == "en") util::i18n::setLang(util::i18n::Lang::En);
}

void forgetEnvironment(const char* name) {
#if defined(_WIN32)
    (void)_putenv_s(name, "");
#else
    (void)unsetenv(name);   // NOLINT(concurrency-mt-unsafe)
#endif
}

bool inputIsTerminal() {
#if defined(_WIN32)
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

std::string environmentValue(const char* name) {
    const char* value = std::getenv(name);   // NOLINT(concurrency-mt-unsafe)
    return value == nullptr ? std::string() : std::string(value);
}

// Vychozi profil apssh: vlastni podslozka spolecne slozky konfigurace (knihovna jmeno slozky nevoli).
std::string defaultProfile() {
    std::string base = environmentValue(util::kConfigDirEnv);
    if (base.empty()) base = util::defaultConfigDirCandidates(util::ConfigDirScope::Local).primary;
    if (base.empty()) return {};
    return util::u8str(util::u8path(base) / "apssh");
}

#if !defined(_WIN32)
#  include <sys/stat.h>
#endif

// M-23: Vynuti soukromou slozku profilu (0700 / chraneny Windows DACL) a soukroma prava 0600
// (bez symlinku) na vsech existujicich souborech profilu pres apssh_access (ithaca::io::ensurePrivateDirectory
// a ithaca::io::enforcePrivateFile).
Status enforceProfileSecurity(const std::string& directory) {
#if defined(APSSH_WITH_SSH)
    return access::secureProfileDirectory(directory);
#else
    if (directory.empty()) return makeError(ErrorCode::InvalidArgument, "profile directory is empty");
    std::error_code ec;
    if (std::filesystem::symlink_status(util::u8path(directory), ec).type() == std::filesystem::file_type::symlink) {
        return makeError(ErrorCode::Io, "profile directory must not be a symlink");
    }
    std::filesystem::create_directories(util::u8path(directory), ec);
    if (ec) return makeError(ErrorCode::Io, ec.message());
#  if !defined(_WIN32)
    if (::chmod(directory.c_str(), 0700) != 0) return makeError(ErrorCode::Io, "cannot chmod 0700 profile directory");
#  endif
    for (const char* name : {"ap.json", "ap.log", "ap.device.json", "ap.device_keys", "ap.user_key.wrapped", "ap.device_list.cbor"}) {
        const std::filesystem::path fp = util::u8path(directory) / name;
        const auto st = std::filesystem::symlink_status(fp, ec);
        if (st.type() == std::filesystem::file_type::symlink) {
            return makeError(ErrorCode::Io, "profile file must not be a symlink");
        }
        if (st.type() != std::filesystem::file_type::not_found) {
#  if !defined(_WIN32)
            if (::chmod(fp.c_str(), 0600) != 0) return makeError(ErrorCode::Io, "cannot chmod 0600 profile file");
#  endif
        }
    }
    return okStatus();
#endif
}

Status checkProfileUnlocked(const std::string& directory) {
#if defined(APSSH_WITH_SSH)
    return access::probeProfileUnlocked(directory);
#else
    (void)directory;
    return okStatus();
#endif
}

// ---- Argumenty ---------------------------------------------------------------------------------------

struct Arguments {
    std::string              profile;
    std::string              relay;
    std::string              service_key;      // --service-key <64-hex>
    std::string              proxy;
    std::string              direct;
    std::string              realm;
    std::string              name;
    std::string              language;         // --lang; prazdne = nezadano
    int                      timeout_s = 30;
    int                      wait_s = -1;      // -1 = vychozi podle prikazu
    int                      frames = 0;       // gui --frames N (jen s APSSH_ENABLE_TEST_HOOKS)
    bool                     hidden = false;   // gui --hidden (jen s APSSH_ENABLE_TEST_HOOKS)
    std::string              screenshot;       // gui --screenshot <soubor> (jen s APSSH_ENABLE_TEST_HOOKS)
    bool                     once = false;
    bool                     yes = false;
    bool                     echo = false;
    bool                     allow_exec = false;
    bool                     end_access = false;
    bool                     no_connect = false;
    std::string              remote_command;   // exec: vse za "--"
    std::string              send_file;
    std::string              route_device;     // route --device <zarizeni>
    long long                size = -1;
    std::string              command;
    std::vector<std::string> positional;
};

int usage(const std::string& problem = std::string()) {
    if (!problem.empty()) std::fprintf(stderr, T("error: %s\n"), problem.c_str());
    std::fprintf(stderr, "%s", T(kUsageEn));
    return kExitUsage;
}

// Text se jednim %s (preklad + hodnota).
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

std::optional<crypto::X25519PublicKey> parseServiceKeyHex(std::string_view text) {
    if (text.size() != 64) return std::nullopt;
    const auto hexNibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
        if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
        return -1;
    };
    bool non_zero = false;
    crypto::X25519PublicKey key{};
    for (size_t i = 0; i < 32; ++i) {
        const int hi = hexNibble(text[2 * i]);
        const int lo = hexNibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        key[i] = static_cast<uint8_t>((hi << 4) | lo);
        non_zero = non_zero || (key[i] != 0);
    }
    if (!non_zero) return std::nullopt;
    return key;
}

// false = spatne argumenty (problem je vypsany).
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
        bool      ok = true;
        if (argument == "--" && out.command == "exec") {
            // Vse za "--" je prikaz pro cil (slova spojena mezerou, jako u ssh).
            for (++index; index < argc; ++index) {
                if (!out.remote_command.empty()) out.remote_command += ' ';
                out.remote_command += argv[index];
            }
            break;
        }
        if (argument == "--profile") ok = value(out.profile);
        else if (argument == "--relay") ok = value(out.relay);
        else if (argument == "--service-key") {
            ok = value(out.service_key) && parseServiceKeyHex(out.service_key).has_value();
            if (!ok) {
                usage(T("--service-key must be 64 non-zero hex characters (32-byte X25519 public key)"));
                return false;
            }
        } else if (argument == "--realm") {
            ok = value(out.realm);
#if !defined(APSSH_ENABLE_TEST_HOOKS)
            if (ok && out.realm != kApsshRealm) {
                usage(T("--realm is locked to 'apssh'"));
                return false;
            }
#endif
        } else if (argument == "--name") ok = value(out.name);
        else if (argument == "--proxy") ok = value(out.proxy);
        else if (argument == "--direct") ok = value(out.direct);
        else if (argument == "--lang") ok = value(out.language) && (out.language == "en" || out.language == "cs");
#if defined(APSSH_ENABLE_TEST_HOOKS)
        else if (argument == "--send") ok = value(out.send_file);
        else if (argument == "--size") { ok = number(parsed) && parsed > 0; out.size = parsed; }
        else if (argument == "--echo") out.echo = true;
        else if (argument == "--frames") { ok = number(parsed) && parsed > 0 && parsed <= 1000000; out.frames = static_cast<int>(parsed); }
        else if (argument == "--screenshot") { ok = value(out.screenshot) && !out.screenshot.empty(); }
        else if (argument == "--hidden") out.hidden = true;
#endif
        else if (argument == "--device") ok = value(out.route_device);
        else if (argument == "--timeout") { ok = number(parsed) && parsed > 0 && parsed <= 86400; out.timeout_s = static_cast<int>(parsed); }
        else if (argument == "--wait") { ok = number(parsed) && parsed <= 86400 * 30; out.wait_s = static_cast<int>(parsed); }
        else if (argument == "--once") out.once = true;
        else if (argument == "--yes") out.yes = true;
        else if (argument == "--allow-exec") out.allow_exec = true;
        else if (argument == "--end-access") out.end_access = true;
        else if (argument == "--no-connect") out.no_connect = true;
        else if (argument.rfind("--", 0) == 0) ok = false;
        else if (out.command.empty()) out.command = argument;
        else out.positional.push_back(argument);
        if (!ok) {
            usage(formatted(T("wrong option or its value: %s"), argument));
            return false;
        }
    }
    if (out.command.empty()) {
        usage();
        return false;
    }
    return true;
}

// ---- Vstup z klavesnice ------------------------------------------------------------------------------

std::string trimWhitespace(std::string text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r')) {
        text.erase(text.begin());
    }
    while (!text.empty() && (text.back() == '\r' || text.back() == ' ' || text.back() == '\t')) {
        text.pop_back();
    }
    return text;
}

// Radek ze standardniho vstupu bez koncovych mezer; nullopt = vstup skoncil nebo prisel signal.
std::optional<std::string> readLine(const char* prompt) {
    if (apssh_cli::stopSignal() != 0) return std::nullopt;
    std::printf("%s", prompt);
    std::fflush(stdout);
    std::string line;
    if (!std::getline(std::cin, line) || apssh_cli::stopSignal() != 0) return std::nullopt;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    return line;
}

// `shell`: za heslem z roury nasleduje vstup terminalu, proto se heslo cte po jednom bajtu primo ze
// systemu (vyrovnavaci pamet knihovny by cast vstupu spolkla).
bool g_password_byte_by_byte = false;

bool readLineByByte(std::string& line) {
    line.clear();
    for (;;) {
        if (apssh_cli::stopSignal() != 0) return false;
        char byte = 0;
#if defined(_WIN32)
        DWORD count = 0;
        if (ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &count, nullptr) == 0 || count == 0) break;
#else
        if (::read(STDIN_FILENO, &byte, 1) != 1) break;
#endif
        if (apssh_cli::stopSignal() != 0) return false;
        if (byte == '\n') return true;
        line.push_back(byte);
    }
    return apssh_cli::stopSignal() == 0 && !line.empty();
}

// Heslo bez zobrazeni: z klavesnice (konzole / terminal s RAII obnovou termios i pri SIGINT/SIGTERM),
// jinak radek standardniho vstupu. Vyzva jde na chybovy vystup. nullopt = zadne heslo nebo signal.
std::optional<crypto::SecretBytes> readPassword(const std::string& prompt) {
    if (apssh_cli::stopSignal() != 0) return std::nullopt;
    std::fprintf(stderr, "%s", prompt.c_str());
    std::fflush(stderr);
#if defined(_WIN32)
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD        mode = 0;
    if (input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0) {
        apssh_cli::QuietTerminalGuard guard;
        wchar_t wide[512];
        DWORD   count = 0;
        const BOOL read = ReadConsoleW(input, wide, 511, &count, nullptr);
        std::fprintf(stderr, "\n");
        if (read == 0 || apssh_cli::stopSignal() != 0) {
            crypto::secureZero(wide, sizeof(wide));
            return std::nullopt;
        }
        while (count > 0 && (wide[count - 1] == L'\r' || wide[count - 1] == L'\n')) --count;
        const int size = count == 0 ? 0 : WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(count), nullptr, 0, nullptr, nullptr);
        crypto::SecretBytes password(static_cast<size_t>(size));
        if (size > 0) WideCharToMultiByte(CP_UTF8, 0, wide, static_cast<int>(count), reinterpret_cast<char*>(password.data()), size, nullptr, nullptr);
        crypto::secureZero(wide, sizeof(wide));
        return password;
    }
#endif
    std::string line;
    bool        got = false;
    bool        was_terminal = false;
    {
        apssh_cli::QuietTerminalGuard quiet_guard;
        was_terminal = quiet_guard.active();
        got = g_password_byte_by_byte ? readLineByByte(line) : static_cast<bool>(std::getline(std::cin, line));
    }
#if !defined(_WIN32)
    if (was_terminal) {
        std::fprintf(stderr, "\n");
    }
#else
    (void)was_terminal;
#endif
    if (apssh_cli::stopSignal() != 0) {
        crypto::secureZero(line.data(), line.size());
        return std::nullopt;
    }
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    std::optional<crypto::SecretBytes> password;
    if (got) password.emplace(crypto::ByteView(reinterpret_cast<const uint8_t*>(line.data()), line.size()));
    crypto::secureZero(line.data(), line.size());
    return password;
}

// Odpoved ano: y / yes / a / ano (v obou jazycich).
bool confirm(const char* question) {
    const std::optional<std::string> answer = readLine(question);
    return answer.has_value() &&
           (*answer == "y" || *answer == "Y" || *answer == "yes" || *answer == "a" || *answer == "A" || *answer == "ano");
}

// ---- Vypis -------------------------------------------------------------------------------------------

std::string hexOf(const uint8_t* data, size_t size) {
    static const char* const kDigits = "0123456789abcdef";
    std::string out;
    for (size_t index = 0; index < size; ++index) {
        out += kDigits[data[index] >> 4];
        out += kDigits[data[index] & 15];
    }
    return out;
}
template <size_t N>
std::string hexOf(const std::array<uint8_t, N>& bytes) { return hexOf(bytes.data(), N); }

// Kod ve skupinach, kazdy radek odsazeny.
void printCode(const ap::secure::Fingerprint& code) {
    const std::string display = ap::secure::fingerprintDisplay(code);
    size_t start = 0;
    while (start <= display.size()) {
        const size_t end = display.find('\n', start);
        std::printf("    %s\n", display.substr(start, end == std::string::npos ? std::string::npos : end - start).c_str());
        if (end == std::string::npos) break;
        start = end + 1;
    }
}

int exitCodeOf(const Status& status, int fallback) { return status.code == ErrorCode::Timeout ? kExitTimeout : fallback; }

// Chyba operace: `what` je uz prelozene.
int report(const std::string& what, const Status& status, int exit_code) {
    std::fprintf(stderr, T("error: %s: %s\n"), what.c_str(), errorText(status).c_str());
    return exitCodeOf(status, exit_code);
}

const char* linkText(ap::connection::ControlConnection::LinkPhase phase) {
    switch (phase) {
        case ap::connection::ControlConnection::LinkPhase::Connecting: return T("connecting");
        case ap::connection::ControlConnection::LinkPhase::Open:       return T("open");
        case ap::connection::ControlConnection::LinkPhase::Waiting:    return T("waiting for the next attempt");
        case ap::connection::ControlConnection::LinkPhase::Stopped:    return T("stopped");
    }
    return T("stopped");
}

// ---- Spolecne kroky ----------------------------------------------------------------------------------

struct Program {
    Arguments                           arguments;
    std::unique_ptr<ap::device::Device> device;

    int timeoutMs() const { return arguments.timeout_s * 1000; }

    // Otevre profil, vynuti 0700/0600, otevre hardwarove/OS klice (C-07), ulozi volby a nastavi jazyk.
    int open() {
        ap::device::Device::Options options;
        options.directory = arguments.profile.empty() ? defaultProfile() : arguments.profile;
        if (options.directory.empty()) {
            return report(T("the profile cannot be opened"), makeError(ErrorCode::InvalidArgument, "profile directory is empty"), kExitProfile);
        }

        // M-23: Vynutit soukromou slozku profilu (0700 / chraneny Windows DACL, zadny symlink)
        // a soukroma prava (0600, zadny symlink) na vsech existujicich souborech profilu.
        const Status pre_secured = enforceProfileSecurity(options.directory);
        if (!pre_secured.ok()) {
            return report(T("the profile cannot be opened"), pre_secured, kExitProfile);
        }

        // Rychla kontrola zamku profilu pred otevrenim OS uloziste klicu, aby druhy proces
        // nad zamcenym profilem nevytvarel zaznamy v Keychain / keyringu.
        {
            const Status probe = checkProfileUnlocked(options.directory);
            if (!probe.ok() && probe.code == ErrorCode::Busy) {
                std::fprintf(stderr, T("error: %s\n"), T("the profile is open in another process (is apssh already running on the same folder?)"));
                return kExitProfile;
            }
        }

        options.log_to_profile = true;
        options.default_realm = kApsshRealm;
        // H-01: Zero-TOFU (automaticky DNS TXT _ap.<FQDN> pres DoH, ulozeny pin nebo --service-key).
        options.require_service_key_pin = true;
        options.allow_unverified_tofu = false;
        if (!arguments.service_key.empty()) {
            const std::optional<crypto::X25519PublicKey> pin = parseServiceKeyHex(arguments.service_key);
            if (!pin.has_value()) {
                return usage(T("--service-key must be 64 non-zero hex characters (32-byte X25519 public key)"));
            }
            options.primary_service_key_pin = *pin;
        }

        // C-07: Hardwarove / OS uloziste klicu zarizeni P-256 (PlatformDeviceKeys, fail-closed).
        bool use_test_software_keys = false;
#if defined(APSSH_ENABLE_TEST_HOOKS)
        const std::string sw_opt = environmentValue("APSSH_TEST_SOFTWARE_KEYS");
        use_test_software_keys = !sw_opt.empty() && sw_opt != "0";
#endif
        if (!use_test_software_keys) {
            Result<std::string> profile_id = crypto::PlatformDeviceKeys::profileIdFromDirectory(options.directory);
            if (!profile_id.ok()) {
                return report(T("the profile cannot be opened"), profile_id.error(), kExitProfile);
            }
            crypto::PlatformDeviceKeys::Options key_opts;
            key_opts.service_name = kKeystoreServiceName;
            key_opts.account_or_profile_id = profile_id.take();
            key_opts.metadata_dir = options.directory;
            key_opts.create_if_missing = true;
            key_opts.allow_software_fallback = false;
            Result<std::unique_ptr<crypto::PlatformDeviceKeys>> hw_keys = crypto::PlatformDeviceKeys::open(key_opts);
            if (!hw_keys.ok()) {
                return report(T("the profile cannot be opened"), hw_keys.error(), kExitProfile);
            }
            options.external_key_store_name = hw_keys.value()->storeKind();
            options.device_keys = std::shared_ptr<crypto::DeviceKeys>(hw_keys.take());
        }

#if defined(APSSH_ENABLE_TEST_HOOKS)
        const std::string test_root = environmentValue("APSSH_TEST_ROOT_FILE");
        if (!test_root.empty()) {
            std::ifstream file(test_root, std::ios::binary);
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            Result<crypto::TlsTrust> trust = crypto::TlsTrust::testRoot(bytes);
            if (!trust.ok()) return report("APSSH_TEST_ROOT_FILE", trust.error(), kExitUsage);
            options.transport.trust = trust.take();
            std::fprintf(stderr, "%s", T("WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n"));
        }
#endif
        // Heslo k proxy z prostredi se precte, hned z nej smaze (prikazy z jinych zarizeni prostredi
        // dedi) a pri odchodu z funkce se bezpecne vynuluje v pameti.
        std::string proxy_password = environmentValue("APSSH_PROXY_PASSWORD");
        struct ZeroStringGuard {
            std::string& value;
            ~ZeroStringGuard() { crypto::secureZero(value.data(), value.size()); }
        } wipe_proxy_password{proxy_password};
        forgetEnvironment("APSSH_PROXY_PASSWORD");
        have_proxy_password = !proxy_password.empty();
        Result<std::unique_ptr<ap::device::Device>> opened = ap::device::Device::open(std::move(options));
        if (!opened.ok()) {
            if (opened.error().code == ErrorCode::Busy) {
                std::fprintf(stderr, T("error: %s\n"), T("the profile is open in another process (is apssh already running on the same folder?)"));
                return kExitProfile;
            }
            return report(T("the profile cannot be opened"), opened.error(), kExitProfile);
        }
        device = opened.take();
        const ap::device::DeviceStatus status = device->status();
        const std::pair<const char*, const std::string*> settings[] = {
            {"proxy", &arguments.proxy}, {"direct", &arguments.direct}, {"relay", &arguments.relay}, {"realm", &arguments.realm}, {"name", &arguments.name}, {"language", &arguments.language}};
        for (const auto& [key, value] : settings) {
            if (value->empty()) continue;
            const std::string name = key;
            const std::string current = name == "proxy"    ? status.settings.proxy
                                        : name == "direct" ? status.settings.direct
                                        : name == "relay"  ? status.settings.relay
                                        : name == "realm"  ? status.settings.realm
                                        : name == "name"   ? status.settings.name
                                                           : status.settings.language;
            if (current == *value) continue;
            const Status stored = device->setSetting(key, *value);
            const std::string option = name == "language" ? std::string("lang") : name;
            if (!stored.ok()) return report(formatted(T("option --%s"), option), stored, kExitUsage);
        }
#if !defined(APSSH_ENABLE_TEST_HOOKS)
        // L-32: V produkci musi byt aktivni realm profilu vzdy "apssh" (ochrana i proti AP_REALM / ap.json).
        if (device->status().settings.realm != kApsshRealm) {
            device.reset();
            return usage(T("--realm is locked to 'apssh'"));
        }
#endif
        // M-23: Zprisnit prava 0600 i na novem ap.json / ap.log vytvorenem pri otevreni a ulozeni voleb.
        const Status post_files_secured = enforceProfileSecurity(device->status().directory);
        if (!post_files_secured.ok()) {
            device.reset();
            return report(T("the profile cannot be opened"), post_files_secured, kExitProfile);
        }
        // --lang > APSSH_LANGUAGE > nastaveni profilu (promenna prostredi uz nastaveni profilu prepisuje).
        useLanguage(arguments.language.empty() ? device->status().settings.language : arguments.language);
        if (!proxy_password.empty()) device->setProxyPassword(proxy_password);   // az k vyslednemu nastaveni
        return kExitOk;
    }

    // Pripoji se k relay a pocka na vyrizene hello. 0 = v poradku.
    bool have_proxy_password = false;
    void askProxyPassword() {
        if (have_proxy_password || device->status().settings.proxy.find('@') == std::string::npos || !inputIsTerminal()) return;
        const std::optional<crypto::SecretBytes> password = readPassword(T("Password for the HTTP proxy: "));
        if (password) {
            std::string plain(reinterpret_cast<const char*>(password->data()), password->size());
            device->setProxyPassword(plain);
            crypto::secureZero(plain.data(), plain.size());
            have_proxy_password = true;
        }
    }

    int connect() {
        if (apssh_cli::stopSignal() != 0) return signalExitCode();
        askProxyPassword();
        if (apssh_cli::stopSignal() != 0) return signalExitCode();
        const Status started = device->connect();
        if (!started.ok()) {
            if (started.code == ErrorCode::VerificationFailed) {
                std::fprintf(stderr, "%s", T("error: the relay did not prove itself with the expected key or certificate - the connection was refused\n"));
            }
            return report(T("connection to the relay"), started, started.code == ErrorCode::InvalidArgument ? kExitUsage : kExitConnection);
        }
        const Status ready = device->waitConnected(timeoutMs());
        if (!ready.ok()) return report(T("connection to the relay"), ready, kExitConnection);
        const std::string proxy = device->status().proxy;
        if (!proxy.empty()) std::fprintf(stderr, T("The connection goes through the proxy %s.\n"), proxy.c_str());   // stdout patri prikazu
        return kExitOk;
    }

    // Cte udalosti, dokud `handler` nevrati navratovy kod. Hlida SIGINT/SIGTERM, konec spojeni, chybu ulozeni
    // a casovou mez (`limit_ms` < 0 = bez meze). Udalost OperationFailed, kterou handler nevyridi, je chyba.
    template <typename Handler>
    int pump(int limit_ms, Handler&& handler) {
        const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(limit_ms < 0 ? 0 : limit_ms);
        for (;;) {
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            int wait_ms = 200;
            if (limit_ms >= 0) {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
                if (left <= 0) {
                    std::fprintf(stderr, "%s", T("error: timed out\n"));
                    return kExitTimeout;
                }
                wait_ms = static_cast<int>(left < 200 ? left : 200);
            }
            for (const ap::device::Event& event : device->waitEvents(wait_ms)) {
                if (apssh_cli::stopSignal() != 0) return signalExitCode();
                const std::optional<int> handled = handler(event);
                if (handled.has_value()) return *handled;
                if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
                    std::fprintf(stderr, T("error: the relay refused operation %s: %s"), failed->operation.c_str(), failed->error.c_str());
                    if (failed->retry_after != 0) std::fprintf(stderr, T(" (try again in %u s)"), failed->retry_after);
                    std::fprintf(stderr, "\n");
                    return kExitFailed;
                }
                if (const auto* storage = std::get_if<ap::device::StorageFailed>(&event)) {
                    std::fprintf(stderr, T("error: the change cannot be stored in the profile (%s): %s\n"), storage->what.c_str(), storage->detail.c_str());
                    return kExitProfile;
                }
                if (std::holds_alternative<ap::device::AccountLost>(event)) {
                    std::fprintf(stderr, "%s", T("the relay does not know this device in the account (it was revoked or the account was created again)\n"));
                }
                if (const auto* changed = std::get_if<ap::device::ConnectionChanged>(&event)) {
                    if (changed->link == ap::connection::ControlConnection::LinkPhase::Stopped) {
                        std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"), ap::control::closeReasonName(changed->close_reason));
                        return kExitConnection;
                    }
                }
            }
        }
    }

    // Najde zarizeni uctu podle jmena nebo zacatku device_id.
    std::optional<ap::device::DeviceRecord> findDevice(const std::string& text) {
        const std::vector<ap::device::DeviceRecord> devices = device->devices();
        std::vector<ap::device::DeviceRecord> matches;
        for (const ap::device::DeviceRecord& record : devices) {
            if (record.name == text) return record;
            if (text.size() >= 6 && hexOf(record.device_id).rfind(text, 0) == 0) matches.push_back(record);
        }
        if (matches.size() == 1) return matches.front();
        std::fprintf(stderr, matches.empty() ? T("error: device '%s' is not in the account (see apssh devices)\n")
                                             : T("error: prefix '%s' matches more devices\n"),
                     text.c_str());
        return std::nullopt;
    }

    int requireAccount() {
        if (device->status().registration == ap::profile::RegistrationState::Registered) return kExitOk;
        std::fprintf(stderr, "%s", T("error: this device has no account (apssh register or apssh device-add)\n"));
        return kExitFailed;
    }

    int runRegistrationFlow(const std::string& email);
    int runDeviceAddFlow(const std::string& email);

    int setup();
    int status();
    int registerAccount();
    int deviceAdd();
    int approve();
    int devices();
    int changeList(bool revoke);
#if defined(APSSH_ENABLE_TEST_HOOKS)
    int connectTo();
#endif
    int listen();
    int exec();
    int shell();
    int route();
    int punch();
#if defined(APSSH_WITH_SSH)
    // Spojeni SSH s cilem pro exec a shell; chybu vypise a vrati nullptr.
    std::unique_ptr<access::RemoteConnection> openRemote(const ap::device::DeviceRecord& target);
#endif
    int gui(int argc, char** argv);
    int resetAccount();
    int forgetServiceKey();
};

void printDevices(const std::vector<ap::device::DeviceRecord>& devices) {
    for (const ap::device::DeviceRecord& record : devices) {
        const char* state = !record.status_known && !record.this_device ? "?" : (record.online ? "online" : "offline");
        std::printf("  %-32s %-8s %s  %s%s\n", record.name.c_str(), ap::identity::deviceClassName(record.device_class),
                    hexOf(record.device_id).substr(0, 12).c_str(), state, record.this_device ? T("  (this device)") : "");
    }
}

int Program::status() {
    const ap::device::DeviceStatus before = device->status();
    std::printf(T("profile:       %s\n"), before.directory.c_str());
    std::printf(T("version:       %s\n"), before.version.c_str());
    std::printf(T("device:        %s (%s, %s)\n"), before.settings.name.c_str(), ap::identity::deviceClassName(before.settings.device_class),
                ap::control::deviceRoleName(before.settings.role));
    std::printf(T("device_id:     %s\n"), hexOf(before.device_id).c_str());
    std::printf(T("keys:          %s\n"), before.key_store.c_str());
    std::printf(T("relay:         %s (realm %s)\n"), before.settings.relay.empty() ? T("(not set)") : before.settings.relay.c_str(),
                before.settings.realm.c_str());
    if (before.service_pin.has_value()) {
        std::printf(T("service key:   pinned for %s, fingerprint:\n"), before.service_pin->relay.c_str());
        printCode(before.service_pin->fingerprint);
    } else {
        std::printf("%s", T("service key:   not pinned yet\n"));
    }
    std::printf(T("account:       %s"), ap::profile::registrationStateName(before.registration));
    if (!before.user_id.empty()) std::printf(T(" (%s, list version %u, devices %zu)"), before.user_id.c_str(), before.device_list_version, before.device_count);
    std::printf("\n");
    if (before.safety_code.has_value()) {
        std::printf("%s", T("account fingerprint:\n"));
        printCode(*before.safety_code);
    }
    if (before.settings.relay.empty()) return kExitOk;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const ap::device::DeviceStatus after = device->status();
    std::printf(T("connection:    %s, the relay %s\n"), linkText(after.link),
                after.registration == ap::profile::RegistrationState::Registered ? T("knows this device as a member of the account")
                                                                                  : T("does not know this device (unregistered)"));
    if (after.pending != ap::device::PendingOperation::None) std::printf(T("in progress:   %s\n"), ap::device::pendingOperationName(after.pending));
    return kExitOk;
}

// Zepta se na kod z telefonu; nullopt = vstup skoncil.
std::optional<std::string> askCode() { return readLine(T("Code from the phone (6 digits): ")); }

int Program::runRegistrationFlow(const std::string& email) {
    const auto sendCode = [&]() -> std::optional<int> {
        const std::optional<std::string> code = askCode();
        if (!code.has_value()) {
            (void)device->cancelRegistration();
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            std::fprintf(stderr, "%s", T("error: no code was entered, registration cancelled\n"));
            return kExitFailed;
        }
        const Status sent = device->completeRegistration(*code);
        if (!sent.ok()) return report(T("code from the phone"), sent, kExitFailed);
        return std::nullopt;
    };

    const ap::device::PendingOperation pending = device->status().pending;
    if (pending == ap::device::PendingOperation::RegistrationWaitingEmail) {
        std::printf("%s", T("Registration is already running: confirm the link in the e-mail.\n"));
    } else if (pending == ap::device::PendingOperation::RegistrationWaitingCode) {
        std::printf("%s", T("Registration is already running: the e-mail is confirmed.\n"));
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else {
        const Status started = device->registerAccount(email);
        if (!started.ok()) return report(T("registration"), started, kExitFailed);
    }
    return pump(-1, [&](const ap::device::Event& event) -> std::optional<int> {
        if (const auto* started = std::get_if<ap::device::RegistrationStarted>(&event)) {
            std::printf(T("An e-mail with a link was sent to the address. Registration code: %s\n"
                          "The page from the e-mail must show the same code. Waiting for the e-mail to be confirmed...\n"),
                        started->registration_code.c_str());
        } else if (std::holds_alternative<ap::device::RegistrationEmailConfirmed>(event)) {
            std::printf("%s", T("The e-mail is confirmed. Add the account to the authenticator app in your phone (QR code on the page).\n"));
            return sendCode();
        } else if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
            if (failed->operation == "register_confirm" && device->status().pending == ap::device::PendingOperation::RegistrationWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* completed = std::get_if<ap::device::RegistrationCompleted>(&event)) {
            std::printf(T("Account created: %s\nAccount fingerprint (compared when another device is added):\n"), completed->user_id.c_str());
            printCode(completed->safety_code);
            return kExitOk;
        } else if (const auto* ended = std::get_if<ap::device::RegistrationEnded>(&event)) {
            std::fprintf(stderr, T("error: registration ended without an account (%s)\n"), ended->reason.c_str());
            return kExitFailed;
        }
        return std::nullopt;
    });
}

int Program::runDeviceAddFlow(const std::string& email) {
    const auto sendCode = [&]() -> std::optional<int> {
        const std::optional<std::string> code = askCode();
        if (!code.has_value()) {
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            std::fprintf(stderr, "%s", T("error: no code was entered\n"));
            return kExitFailed;
        }
        const Status sent = device->confirmDeviceAdd(*code);
        if (!sent.ok()) return report(T("code from the phone"), sent, kExitFailed);
        return std::nullopt;
    };
    const auto comparePairingCode = [&](const ap::secure::Fingerprint& code) -> std::optional<int> {
        std::printf("%s", T("Pairing code - must be the same on the approving computer (apssh approve):\n"));
        printCode(code);
        if (confirm(T("Does the code match on both devices? [y/N]: "))) {
            const Status confirmed = device->confirmPairingCode();
            if (!confirmed.ok()) return report(T("confirmation of the pairing code"), confirmed, kExitFailed);
            std::printf("%s", T("Waiting for approval on a computer of the account...\n"));
            return std::nullopt;
        }
        (void)device->discardDeviceAdd();
        if (apssh_cli::stopSignal() != 0) return signalExitCode();
        std::fprintf(stderr, "%s", T("Adding cancelled: the pairing code was not confirmed.\n"));
        return kExitFailed;
    };

    const ap::device::DeviceStatus current = device->status();
    if (current.pending == ap::device::PendingOperation::DeviceAddWaitingCode) {
        std::printf("%s", T("Adding is already running.\n"));
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else if (current.pending == ap::device::PendingOperation::DeviceAddWaitingPairing && current.pairing_code.has_value()) {
        std::printf("%s", T("Adding is already running.\n"));
        if (const std::optional<int> failed = comparePairingCode(*current.pairing_code)) return *failed;
    } else {
        const Status started = device->requestDeviceAdd(email);
        if (!started.ok()) return report(T("adding the device"), started, kExitFailed);
    }
    bool completed = false;
    return pump(-1, [&](const ap::device::Event& event) -> std::optional<int> {
        if (std::holds_alternative<ap::device::DeviceAddStarted>(event)) {
            std::printf("%s", T("The request is at the relay. On a computer of the account run: apssh approve\n"));
            return sendCode();
        }
        if (const auto* failed = std::get_if<ap::device::OperationFailed>(&event)) {
            if (failed->operation == "device_add_confirm" && device->status().pending == ap::device::PendingOperation::DeviceAddWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* ready = std::get_if<ap::device::PairingCodeReady>(&event)) {
            return comparePairingCode(ready->pairing_code);
        } else if (const auto* done = std::get_if<ap::device::DeviceAddCompleted>(&event)) {
            std::printf(T("This device is in the account %s. Account fingerprint:\n"), done->user_id.c_str());
            printCode(done->safety_code);
            completed = true;   // jeste pockat, az relay prijme hello se seznamem
        } else if (const auto* hello = std::get_if<ap::device::Connected>(&event)) {
            if (completed && hello->registered) return kExitOk;
        } else if (const auto* ended = std::get_if<ap::device::DeviceAddEnded>(&event)) {
            std::fprintf(stderr, T("error: adding ended without a result (%s)\n"), ended->reason.c_str());
            return kExitFailed;
        }
        return std::nullopt;
    });
}

// H-01 / C-07: Zjednoduseny interaktivni 4krokovy pruvodce nastavenim CLI (`apssh setup`).
int Program::setup() {
    if (!arguments.positional.empty()) return usage("setup");
    if (device->status().registration == ap::profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apssh status)\n"));
        return kExitFailed;
    }

    // (1) Gateway FQDN + automaticke overeni _ap.<FQDN> DNS TXT pres DoH.
    std::printf("%s", T("=== Step 1/4: Gateway & DNS TXT verification ===\n"));
    std::string relay_value = arguments.relay;
    if (relay_value.empty()) {
        const std::optional<std::string> entered = readLine(T("Gateway FQDN (e.g. relay.example.test): "));
        if (!entered.has_value()) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
        relay_value = trimWhitespace(*entered);
        if (relay_value.empty()) relay_value = device->status().settings.relay;
    }
    if (relay_value.empty()) {
        std::fprintf(stderr, "%s", T("error: gateway address is required\n"));
        return kExitUsage;
    }
    if (device->status().settings.relay != relay_value) {
        const Status stored = device->setSetting("relay", relay_value);
        if (!stored.ok()) return report(formatted(T("option --%s"), "relay"), stored, kExitUsage);
    }
    const Result<ap::transport::RelayAddress> parsed_relay = ap::transport::RelayAddress::parse(relay_value);
    if (!parsed_relay.ok()) return report(formatted(T("option --%s"), "relay"), parsed_relay.error(), kExitUsage);

    std::printf(T("Verifying _ap.%s DNS TXT record over DoH and connecting to %s...\n"),
                parsed_relay.value().host.c_str(), relay_value.c_str());
    const int connected = connect();
    const ap::device::DeviceStatus post_connect = device->status();
    for (const ap::device::OnboardingStep& step : post_connect.onboarding_steps) {
        std::printf(T("  [%s] %s%s%s\n"), ap::device::onboardingStepStateName(step.state), step.id.c_str(),
                    step.detail.empty() ? "" : ": ", step.detail.c_str());
    }
    if (connected != kExitOk) return connected;
    std::printf(T("Gateway verified (pin source: %s).\n"), post_connect.pin_source.c_str());
    if (post_connect.service_pin.has_value()) {
        printCode(post_connect.service_pin->fingerprint);
    }

    // (2) Novy ucet vs. existujici ucet + e-mail.
    std::printf("%s", T("=== Step 2/4: Account selection ===\n"));
    const std::optional<std::string> mode_line =
        readLine(T("Account mode - [1] Create new account, [2] Add device to existing account [1/2]: "));
    if (!mode_line.has_value()) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
    std::string mode = trimWhitespace(*mode_line);
    std::transform(mode.begin(), mode.end(), mode.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    const bool is_new_account = (mode == "1" || mode == "new" || mode == "register" || mode == "r1");
    const bool is_existing_account = (mode == "2" || mode == "existing" || mode == "add" || mode == "device-add" || mode == "r2");
    if (!is_new_account && !is_existing_account) {
        std::fprintf(stderr, "%s", T("error: enter 1 (new account) or 2 (existing account)\n"));
        return kExitUsage;
    }
    const std::optional<std::string> email_line = readLine(T("Account e-mail: "));
    if (!email_line.has_value()) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
    const std::string email = trimWhitespace(*email_line);
    if (email.empty()) {
        std::fprintf(stderr, "%s", T("error: e-mail address is required\n"));
        return kExitUsage;
    }

    // (3) Jmeno zarizeni + 6mistny TOTP kod z externiho autentikatoru + potvrzeni parovaciho kodu.
    std::printf("%s", T("=== Step 3/4: Device name & external authenticator TOTP ===\n"));
    if (arguments.name.empty()) {
        const std::string current_name = device->status().settings.name;
        const std::string prompt = formatted(T("Device name [%s]: "), current_name);
        const std::optional<std::string> name_line = readLine(prompt.c_str());
        if (!name_line.has_value()) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
        const std::string chosen_name = trimWhitespace(*name_line);
        if (!chosen_name.empty() && chosen_name != current_name) {
            device->disconnect();
            (void)device->waitEvents(0);   // vyprazdnit udalost Stopped(local) po cilene zmene jmena pred reconnectem
            const Status stored_name = device->setSetting("name", chosen_name);
            if (!stored_name.ok()) return report(formatted(T("option --%s"), "name"), stored_name, kExitUsage);
            const Status secured = enforceProfileSecurity(device->status().directory);
            if (!secured.ok()) return report(T("the profile cannot be opened"), secured, kExitProfile);
            const int reconnected = connect();
            if (reconnected != kExitOk) return reconnected;
            (void)device->waitEvents(0);
        }
    }
    std::printf("%s", T("Note: Use an external authenticator app on your phone (APSSH has no built-in TOTP vault).\n"));

    const int flow_rc = is_new_account ? runRegistrationFlow(email) : runDeviceAddFlow(email);
    if (flow_rc != kExitOk) return flow_rc;

    // (4) Souhrn s device_id.
    const ap::device::DeviceStatus summary = device->status();
    std::printf("%s", T("=== Step 4/4: Setup summary ===\n"));
    std::printf("%s", T("Setup complete.\n"));
    std::printf(T("account:       %s"), ap::profile::registrationStateName(summary.registration));
    if (!summary.user_id.empty()) {
        std::printf(T(" (%s, list version %u, devices %zu)"),
                    summary.user_id.c_str(), summary.device_list_version, summary.device_count);
    }
    std::printf("\n");
    std::printf(T("device:        %s (%s, %s)\n"), summary.settings.name.c_str(),
                ap::identity::deviceClassName(summary.settings.device_class),
                ap::control::deviceRoleName(summary.settings.role));
    std::printf(T("device_id:     %s\n"), hexOf(summary.device_id).c_str());
    std::printf(T("keys:          %s\n"), summary.key_store.c_str());
    std::printf(T("relay:         %s (realm %s)\n"), summary.settings.relay.c_str(), summary.settings.realm.c_str());
    return kExitOk;
}

int Program::registerAccount() {
    if (arguments.positional.size() != 1) return usage("register <e-mail>");
    if (device->status().registration == ap::profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apssh status)\n"));
        return kExitFailed;
    }
    const int connected = connect();
    if (connected != kExitOk) return connected;
    return runRegistrationFlow(arguments.positional[0]);
}

int Program::deviceAdd() {
    if (arguments.positional.size() != 1) return usage("device-add <e-mail>");
    if (device->status().registration == ap::profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apssh status)\n"));
        return kExitFailed;
    }
    const int connected = connect();
    if (connected != kExitOk) return connected;
    return runDeviceAddFlow(arguments.positional[0]);
}

int Program::approve() {
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    std::printf("%s", T("Waiting for a request to add a device...\n"));
    const int wait_s = arguments.wait_s < 0 ? 600 : arguments.wait_s;
    std::optional<ap::control::Id16> decided;
    bool                         approved = false;
    return pump(wait_s == 0 ? -1 : wait_s * 1000, [&](const ap::device::Event& event) -> std::optional<int> {
        if (const auto* request = std::get_if<ap::device::DeviceAddRequested>(&event)) {
            if (decided.has_value()) return std::nullopt;
            std::printf(T("Device '%s' (%s) from address %s asks to be added to the account.\n"), request->device_name.c_str(),
                        ap::identity::deviceClassName(request->device_class), request->client_address.c_str());
            if (request->replaces_device_id.has_value()) {
                std::printf(T("WARNING: it replaces the device of the same name (%s).\n"), hexOf(*request->replaces_device_id).substr(0, 12).c_str());
            }
            std::printf("%s", T("Pairing code - must be the same on the new device:\n"));
            printCode(request->pairing_code);
            approved = confirm(T("Does the code match and do you want to add the device? [y/N]: "));
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            const Status sent = approved ? device->approveDeviceAdd(request->pairing_id) : device->rejectDeviceAdd(request->pairing_id);
            if (!sent.ok()) return report(T("decision on the request"), sent, kExitFailed);
            decided = request->pairing_id;
        } else if (const auto* resolved = std::get_if<ap::device::DeviceAddResolved>(&event)) {
            if (!decided.has_value() || resolved->pairing_id != *decided) {
                std::printf(T("The request was handled elsewhere in the meantime (%s).\n"), resolved->outcome.c_str());
                return std::nullopt;
            }
            std::printf("%s", resolved->outcome == "approved" ? T("The device has been added to the account.\n") : T("The request was rejected.\n"));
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
    // Stav zarizeni posila relay po hello: chvili pockat, az ho bude mit kazde zarizeni seznamu.
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(3000);
    for (;;) {
        if (apssh_cli::stopSignal() != 0) return signalExitCode();
        const std::vector<ap::device::DeviceRecord> list = device->devices();
        bool complete = true;
        for (const ap::device::DeviceRecord& record : list) complete = complete && (record.status_known || record.this_device);
        if (complete || Clock::now() >= deadline) break;
        (void)device->waitEvents(200);
    }
    const ap::device::DeviceStatus current = device->status();
    std::printf(T("Account %s, list version %u:\n"), current.user_id.c_str(), current.device_list_version);
    printDevices(device->devices());
    return kExitOk;
}

int Program::changeList(bool revoke) {
    if (arguments.positional.size() != (revoke ? 1u : 2u)) return usage(revoke ? T("revoke <device>") : T("rename <device> <new name>"));
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;
    if (revoke && !arguments.yes) {
        std::printf(T("Device '%s' (%s) will lose access to the account.\n"), target->name.c_str(), hexOf(target->device_id).substr(0, 12).c_str());
        if (!confirm(T("Really revoke? [y/N]: "))) {
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            std::fprintf(stderr, "%s", T("Revocation cancelled.\n"));
            return kExitFailed;
        }
    }
    const Status sent = revoke ? device->revoke(target->device_id) : device->rename(target->device_id, arguments.positional[1]);
    if (!sent.ok()) return report(revoke ? T("revocation") : T("renaming"), sent, kExitFailed);
    // Novy seznam je podepsany a ulozeny; relay ho prijme s novym hello.
    return pump(timeoutMs(), [&](const ap::device::Event& event) -> std::optional<int> {
        if (std::holds_alternative<ap::device::Connected>(event)) {
            std::printf(revoke ? T("Device '%s' has been revoked (list version %u).\n") : T("Device '%s' has a new name (list version %u).\n"),
                        target->name.c_str(), device->status().device_list_version);
            return kExitOk;
        }
        return std::nullopt;
    });
}

#if defined(APSSH_ENABLE_TEST_HOOKS)
// Vzor dat pro mereni: bajt i = (i * 31 + 7) % 251.
std::vector<uint8_t> patternBytes(size_t size) {
    std::vector<uint8_t> data(size);
    for (size_t index = 0; index < size; ++index) data[index] = static_cast<uint8_t>((index * 31 + 7) % 251);
    return data;
}

// Proc relace nejde primo (jen pri relay a znamem duvodu); text duvodu podle kodu z knihovny, pak podrobnost.
void printPathReason(const ap::device::Session& session) {
    const std::string reason = session.pathReason();
    if (reason.empty() || reason == "not_eligible" || session.path().rfind("direct", 0) == 0) return;
    static const std::map<std::string, const char*> texts = {
        {"off", "the direct path is switched off in the settings"},
        {"recent_failure", "an earlier direct attempt to this computer failed a short time ago and is not repeated yet"},
        {"busy", "another direct attempt to this computer is running"},
        {"helper_refused", "the other computer refused or did not answer the helper request for the direct path"},
        {"helper_not_opened", "the helper session for the direct path did not open in time"},
        {"no_answer", "the other computer did not answer the offer of the direct path in time (older version?)"},
        {"no_address", "the other computer offered no network address for the direct path"},
        {"no_path", "no packet got through on the direct path (firewall, NAT or isolated Wi-Fi?)"},
        {"internal", "the direct path could not be started on this computer"},
        {"cancelled", "the direct attempt was cancelled"},
        {"not_offered", "the other computer did not offer a direct path, or it was not found in time"},
        {"relay_first", "the first data arrived over the relay"},
    };
    const auto found = texts.find(reason);
    std::printf(T("Why not direct: %s (%s).\n"), found != texts.end() ? T(found->second) : reason.c_str(), session.pathDetail().c_str());
}

int Program::connectTo() {
    const int modes = (arguments.echo ? 1 : 0) + (arguments.send_file.empty() ? 0 : 1) + (arguments.size > 0 ? 1 : 0);
    if (arguments.positional.size() != 1 || modes != 1) return usage(T("connect <device> --size N | --send <file> | --echo"));
    const int account = requireAccount();
    if (account != kExitOk) return account;
    std::vector<uint8_t> payload;
    if (!arguments.send_file.empty()) {
        std::ifstream file(arguments.send_file, std::ios::binary);
        if (!file.good()) {
            std::fprintf(stderr, T("error: file '%s' cannot be read\n"), arguments.send_file.c_str());
            return kExitUsage;
        }
        payload.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    } else if (arguments.size > 0) {
        payload = patternBytes(static_cast<size_t>(arguments.size));
    }
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;

    const Clock::time_point started = Clock::now();
    Result<std::unique_ptr<ap::device::Session>> opened = device->connectTo(target->device_id, kApplication, timeoutMs());
    if (!opened.ok()) return report(T("connection to the device"), opened.error(), opened.error().code == ErrorCode::Io ? kExitConnection : kExitFailed);
    ap::device::Session& session = *opened.value();
    const Status open = session.waitOpen(timeoutMs());
    if (!open.ok()) return report(T("verification of the peer"), open, kExitFailed);
    const double setup_s = std::chrono::duration<double>(Clock::now() - started).count();
    std::printf(T("The session with '%s' is open (peer verified, %.2f s).\n"), target->name.c_str(), setup_s);
    std::printf(T("Path of the data: %s.\n"), session.path().c_str());
    printPathReason(session);

    if (arguments.echo) {
        for (;;) {
            if (apssh_cli::stopSignal() != 0) break;
            const std::optional<std::string> line = readLine("> ");
            if (!line.has_value()) break;
            const std::string text = *line + "\n";
            const Status sent = session.send(ap::control::ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
            if (!sent.ok()) return report(T("sending"), sent, kExitFailed);
            std::string answer;
            while (answer.size() < text.size() && apssh_cli::stopSignal() == 0) {
                const ap::device::Session::Received received = session.receive(timeoutMs());
                answer.append(received.data.begin(), received.data.end());
                if (received.closed || received.data.empty()) break;
            }
            std::printf("%s", answer.c_str());
            if (answer.size() < text.size()) {
                std::fprintf(stderr, "%s", T("error: the peer did not answer\n"));
                return kExitFailed;
            }
        }
        session.close();
        return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitOk;
    }

    // Odesilani bezi ve vlastnim vlakne: protejsek vraci data hned a obe strany maji zpetny tlak.
    const Clock::time_point transfer_started = Clock::now();
    Status sender_status = okStatus();
    std::thread sender([&] {
        for (size_t offset = 0; offset < payload.size() && sender_status.ok() && apssh_cli::stopSignal() == 0; offset += kSendChunk) {
            const size_t size = payload.size() - offset < kSendChunk ? payload.size() - offset : kSendChunk;
            sender_status = session.send(ap::control::ByteView(payload.data() + offset, size));
        }
    });
    std::vector<uint8_t> returned;
    returned.reserve(payload.size());
    bool lost = false;
    while (returned.size() < payload.size()) {
        if (apssh_cli::stopSignal() != 0) {
            lost = true;
            break;
        }
        const ap::device::Session::Received received = session.receive(timeoutMs());
        returned.insert(returned.end(), received.data.begin(), received.data.end());
        if (received.closed || received.data.empty()) {
            lost = true;
            break;
        }
    }
    if (lost) session.close();   // odblokuje odesilani
    sender.join();
    const double seconds = std::chrono::duration<double>(Clock::now() - transfer_started).count();
    session.close();
    if (apssh_cli::stopSignal() != 0) return signalExitCode();
    if (!sender_status.ok()) return report(T("sending"), sender_status, kExitFailed);
    if (lost || returned != payload) {
        std::fprintf(stderr, T("error: %zu of %zu B came back%s\n"), returned.size(), payload.size(),
                     returned.size() == payload.size() ? T(", the data differ") : "");
        return kExitFailed;
    }
    const double megabytes = static_cast<double>(payload.size()) / (1024.0 * 1024.0);
    std::printf(T("Sent and received back %zu B, the data match. Time %.2f s, %.2f MiB/s in each direction.\n"), payload.size(), seconds,
                seconds > 0 ? megabytes / seconds : 0.0);
    return kExitOk;
}

// Obslouzi jednu prichozi testovaci echo relaci (jen s APSSH_ENABLE_TEST_HOOKS): vraci vse, co prijde.
void echoSession(std::shared_ptr<ap::device::Session> session, std::atomic<int>& finished) {
    const Status open = session->waitOpen(30000);
    if (!open.ok()) {
        std::printf(T("The session from '%s' did not open: %s\n"), session->peerName().c_str(), errorText(open).c_str());
        finished.fetch_add(1);
        return;
    }
    std::printf(T("Path of the data: %s.\n"), session->path().c_str());
    printPathReason(*session);
    uint64_t total = 0;
    while (apssh_cli::stopSignal() == 0) {
        const ap::device::Session::Received received = session->receive(200);
        if (!received.data.empty()) {
            total += received.data.size();
            if (!session->send(received.data).ok()) break;
        }
        if (received.closed) break;
    }
    session->close();
    std::printf(T("The session from '%s' ended: returned %llu B.\n"), session->peerName().c_str(), static_cast<unsigned long long>(total));
    finished.fetch_add(1);
}
#endif

int Program::listen() {
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    std::printf(T("Listening as '%s'. Quit: Ctrl+C.\n"), device->status().settings.name.c_str());
#if defined(APSSH_WITH_SSH)
    // Sluzba vzdaleneho pristupu: bez --allow-exec kazdou relaci "apssh" odmitne (volajici se dozvi proc).
    std::unique_ptr<access::AccessService> service;
    {
        access::AccessService::Options options;
        options.allow_exec = arguments.allow_exec;
        if (arguments.allow_exec) {
            // Vlastni pristupove heslo: zadava se po kazdem startu, drzi se jen v pameti (L-30: aspon 8 znaku).
            std::optional<crypto::SecretBytes> first =
                readPassword(T("Access password other devices must enter to run commands here (not the system password, at least 8 characters): "));
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            const std::optional<crypto::SecretBytes> second = readPassword(T("Repeat the access password: "));
            if (apssh_cli::stopSignal() != 0) return signalExitCode();
            auto password = std::make_shared<access::AccessPassword>();
            if (!first.has_value() || !second.has_value() || !crypto::constantTimeEqual(first->view(), second->view()) ||
                !password->set(std::move(*first))) {
                std::fprintf(stderr, "%s", T("error: the two passwords differ or are shorter than 8 characters\n"));
                return kExitUsage;
            }
            options.verifier = std::move(password);
        }
        Result<std::unique_ptr<access::AccessService>> opened = access::AccessService::open(*device, std::move(options));
        if (!opened.ok()) {
            if (arguments.allow_exec) return report(T("remote access service"), opened.error(), kExitProfile);
        } else {
            service = opened.take();
        }
    }
    if (arguments.allow_exec) {
        const access::AccessService::Info info = service->info();
        std::printf(T("Remote commands are ALLOWED: they run under the account '%s'; a calling device enters your access password the first time.\n"),
                    info.account.c_str());
        std::printf(T("SSH host key: %s\n"), info.host_key_fingerprint.c_str());
        if (!info.verifier_available) {
            std::fprintf(stderr, T("WARNING: the account password cannot be verified on this system (verifier '%s') - remote commands will be refused\n"),
                         info.verifier.c_str());
        }
    }
#else
    if (arguments.allow_exec) {
        std::fprintf(stderr, "%s", T("error: this program is built without SSH (APSSH_WITH_SSH) - it cannot run remote commands\n"));
        return kExitUsage;
    }
#endif
#if defined(APSSH_ENABLE_TEST_HOOKS)
    std::vector<std::thread>                       workers;
    std::vector<std::shared_ptr<ap::device::Session>> echo_sessions;
#endif
    std::atomic<int>        finished{0};
    const int               wait_ms = arguments.wait_s <= 0 ? -1 : arguments.wait_s * 1000;
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(wait_ms < 0 ? 0 : wait_ms);
    int                     result = kExitOk;
    // Cesta k relay pro mapu ostatnich pocitacu (mereni a vymena po peti minutach).
    ap::device::RouteShare routes(*device, {});
    routes.start();
    for (;;) {
        if (apssh_cli::stopSignal() != 0) {
            result = signalExitCode();
            break;
        }
        if (arguments.once && finished.load() > 0) break;
        if (wait_ms >= 0 && Clock::now() >= deadline) {
            if (arguments.once) {
                std::fprintf(stderr, "%s", T("error: no session came\n"));
                result = kExitTimeout;
            }
            break;
        }
        bool stopped = false;
        for (const ap::device::Event& event : device->waitEvents(200)) {
            if (apssh_cli::stopSignal() != 0) {
                result = signalExitCode();
                stopped = true;
                break;
            }
            if (const auto* incoming = std::get_if<ap::device::IncomingSession>(&event)) {
                if (incoming->application != ap::device::kRouteApplication)
                    std::printf(T("Incoming session from '%s' (%s).\n"), incoming->from_device_name.c_str(), incoming->application.c_str());
                if (incoming->application == ap::device::kRouteApplication) {
                    routes.serve(incoming->session_id);
                    continue;
                }
                if (incoming->application == ap::device::kPunchApplication) {
                    routes.serve(incoming->session_id, [this](ap::device::Session& session, const std::function<bool()>& stopping) { ap::device::answerPunch(*device, session, stopping); });
                    continue;
                }
                if (incoming->application == kRemoteApplication) {
                    // Vzdaleny pristup neni echo: obslouzi ho sluzba (bez --allow-exec ho odmitne).
#if defined(APSSH_WITH_SSH)
                    if (service != nullptr) {
                        Result<std::unique_ptr<ap::device::Session>> remote = device->acceptIncoming(incoming->session_id);
                        const Status served = remote.ok() ? service->serve(remote.take()) : Status(remote.error());
                        if (!served.ok()) std::fprintf(stderr, T("error: the remote access session cannot be served: %s\n"), errorText(served).c_str());
                        if (served.ok() && !arguments.allow_exec) std::printf("%s", T("Remote command refused (listen runs without --allow-exec).\n"));
                        finished.fetch_add(1);
                        continue;
                    }
#endif
                    (void)device->rejectIncoming(incoming->session_id);
                    std::printf("%s", T("Remote access session refused.\n"));
                    continue;
                }
#if defined(APSSH_ENABLE_TEST_HOOKS)
                if (incoming->application == kApplication) {
                    Result<std::unique_ptr<ap::device::Session>> accepted = device->acceptIncoming(incoming->session_id);
                    if (!accepted.ok()) {
                        std::fprintf(stderr, T("error: the session cannot be accepted: %s\n"), errorText(accepted.error()).c_str());
                        continue;
                    }
                    std::shared_ptr<ap::device::Session> shared_session(accepted.take());
                    echo_sessions.push_back(shared_session);
                    workers.emplace_back(echoSession, std::move(shared_session), std::ref(finished));
                    continue;
                }
#endif
                // L-33: V produkcnim sestaveni jsou neautentizovane "apsshtest" i nezname aplikace vzdy odmitnuty.
                (void)device->rejectIncoming(incoming->session_id);
                std::printf(T("Incoming session for unsupported application '%s' refused.\n"), incoming->application.c_str());
            } else if (const auto* changed = std::get_if<ap::device::ConnectionChanged>(&event)) {
                if (changed->link == ap::connection::ControlConnection::LinkPhase::Stopped) {
                    std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"), ap::control::closeReasonName(changed->close_reason));
                    stopped = true;
                } else if (!changed->connected && !changed->detail.empty()) {
                    std::printf(T("Connection to the relay: %s (%s)\n"), linkText(changed->link), changed->detail.c_str());
                }
            } else if (std::holds_alternative<ap::device::AccountLost>(event)) {
                std::fprintf(stderr, "%s", T("the relay does not know this device in the account (it was revoked or the account was created again)\n"));
            }
        }
        if (stopped) {
            if (apssh_cli::stopSignal() == 0) result = kExitConnection;
            break;
        }
    }
#if defined(APSSH_ENABLE_TEST_HOOKS)
    if (apssh_cli::stopSignal() != 0) {
        for (const auto& s : echo_sessions) {
            if (s != nullptr) s->close();
        }
    }
    for (std::thread& worker : workers) {
        if (worker.joinable()) worker.join();
    }
#endif
#if defined(APSSH_WITH_SSH)
    if (service != nullptr) service->shutdown();
#endif
    return result;
}

#if defined(APSSH_WITH_SSH)
std::unique_ptr<access::RemoteConnection> Program::openRemote(const ap::device::DeviceRecord& record) {
    const ap::device::DeviceRecord* target = &record;
    access::ConnectOptions options;
    options.timeout_ms = timeoutMs();
    const std::string target_name = target->name;
    options.password = [&target_name](const ssh::PasswordRequest& request) -> std::optional<crypto::SecretBytes> {
        if (apssh_cli::stopSignal() != 0) return std::nullopt;
        if (request.attempt > 1) std::fprintf(stderr, "%s", T("The password does not match.\n"));
        // Vyzvu sestavuje cil (jmeno uctu); zarizeni doplnujeme my.
        return readPassword("[" + target_name + "] " + request.prompt);
    };
    Result<std::unique_ptr<access::RemoteConnection>> connection = access::RemoteConnection::open(*device, target->device_id, options);
    if (!connection.ok()) {
        if (apssh_cli::stopSignal() != 0) return nullptr;
        const Error& error = connection.error();
        if (error.message == "policy_denied") {
            std::fprintf(stderr, T("error: device '%s' does not allow remote commands (on the target: apssh listen --allow-exec)\n"), target_name.c_str());
        } else if (error.message == "password_required") {
            std::fprintf(stderr, "%s", T("error: the target wants the account password and none was entered\n"));
        } else if (error.message == "bad_password") {
            std::fprintf(stderr, "%s", T("error: the password does not match\n"));
        } else if (error.message.rfind("blocked:", 0) == 0) {
            std::fprintf(stderr, T("error: too many wrong passwords - this device is blocked on the target for %s more s\n"), error.message.substr(8).c_str());
        } else if (error.message == "verifier_unavailable") {
            std::fprintf(stderr, "%s", T("error: the target cannot verify the account password (the password verifier of the operating system is missing)\n"));
        } else if (error.message == "host_key_mismatch") {
            std::fprintf(stderr, "%s",
                         T("error: the target did not prove itself in SSH with the key that sent the verified session - the connection was refused\n"));
        } else {
            std::fprintf(stderr, T("error: connection to device '%s': %s\n"), target_name.c_str(), errorText(error).c_str());
        }
        return nullptr;
    }
    return std::move(connection.value());
}
#endif

// Prikaz na jinem zarizeni. Vlastni hlasky jdou jen na chybovy vystup.
int Program::exec() {
    if (arguments.positional.size() != 1 || arguments.remote_command.empty()) return usage(T("exec <device> [--end-access] -- <command>"));
#if !defined(APSSH_WITH_SSH)
    std::fprintf(stderr, "%s", T("error: this program is built without SSH (APSSH_WITH_SSH) - it cannot run remote commands\n"));
    return kExitExecFailed;
#else
    if (requireAccount() != kExitOk || connect() != kExitOk) {
        return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitExecFailed;
    }
    const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitExecFailed;

    const std::string target_name = target->name;
#  if defined(_WIN32)
    // Vystup prikazu jsou bajty: zadny prevod koncu radku.
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#  endif
    ssh::ExecRequest request;
    request.command = arguments.remote_command;
    request.cancel = [] { return apssh_cli::stopSignal() != 0; };
    request.on_output = [](std::span<const uint8_t> data, bool is_stderr) {
        std::FILE* out = is_stderr ? stderr : stdout;
        std::fwrite(data.data(), 1, data.size(), out);
        std::fflush(out);
    };
    const std::unique_ptr<access::RemoteConnection> connection = openRemote(*target);
    if (connection == nullptr) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitExecFailed;
    Result<ssh::ExecResult> result = connection->ssh().exec(request);
    if (result.ok() && arguments.end_access && apssh_cli::stopSignal() == 0) {
        const Status ended = connection->ssh().endAccess();
        if (!ended.ok()) std::fprintf(stderr, T("error: the access grant on the target could not be ended: %s\n"), errorText(ended).c_str());
    }
    connection->close();
    if (apssh_cli::stopSignal() != 0) return signalExitCode();
    if (!result.ok()) {
        std::fprintf(stderr, T("error: command on device '%s': %s\n"), target_name.c_str(), errorText(result.error()).c_str());
        return kExitExecFailed;
    }
    if (result.value().exit_status < 0) {
        std::fprintf(stderr, T("error: the target did not send the exit status of the command%s%s\n"),
                     result.value().exit_signal.empty() ? "" : T(" - signal "), result.value().exit_signal.c_str());
        return kExitExecFailed;
    }
    return result.value().exit_status & 0xff;
#endif
}

// Interaktivni terminal na jinem zarizeni (jako ssh). Vlastni hlasky jdou jen na chybovy vystup.
int Program::shell() {
    if (arguments.positional.size() != 1) return usage(T("shell <device>"));
#if !defined(APSSH_WITH_SSH)
    std::fprintf(stderr, "%s", T("error: this program is built without SSH (APSSH_WITH_SSH) - it cannot run remote commands\n"));
    return kExitExecFailed;
#else
    // Vstup z roury: heslo se cte po radcich a zbytek patri terminalu, proto bez vyrovnavaci pameti.
    g_password_byte_by_byte = true;
    if (requireAccount() != kExitOk || connect() != kExitOk) {
        return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitExecFailed;
    }
    const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitExecFailed;
    const std::unique_ptr<access::RemoteConnection> connection = openRemote(*target);
    if (connection == nullptr) return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitExecFailed;

    Result<ssh::ShellResult> result = makeError(ErrorCode::Internal, "the terminal did not start");
    {
        apssh_cli::Console      console;
        apssh_cli::EscapeFilter escape;
        std::vector<uint8_t>    typed;
        ssh::ShellRequest       request;
        const std::string       term = environmentValue("TERM");
        if (!term.empty()) request.term = term;
        request.size = console.size();
        request.current_size = [&console] { return console.size(); };
        request.read_input = [&](std::vector<uint8_t>& input) {
            if (apssh_cli::stopSignal() != 0) return false;
            typed.clear();
            console.read(typed);
            if (!console.interactive()) {
                input.insert(input.end(), typed.begin(), typed.end());
                return true;
            }
            return escape.feed(typed, input);
        };
        request.on_output = [&console](std::span<const uint8_t> data) { console.write(data); };
        result = connection->ssh().shell(request);
    }   // tady se terminal vraci do puvodniho nastaveni (termios / ConsoleMode)
    connection->close();
    if (apssh_cli::stopSignal() != 0) return signalExitCode();
    if (!result.ok()) {
        std::fprintf(stderr, T("error: terminal on device '%s': %s\n"), target->name.c_str(), errorText(result.error()).c_str());
        return kExitExecFailed;
    }
    if (result.value().disconnected) {
        std::fprintf(stderr, "%s", T("\nDisconnected.\n"));
        return kExitExecFailed;
    }
    return result.value().exit_status < 0 ? kExitExecFailed : result.value().exit_status & 0xff;
#endif
}

// Cesta k relay (nebo k zadanemu pocitaci): routery po skocich s adresou, jmenem z DNS a odezvou.
int printRoute(const std::string& host) {
    std::fprintf(stderr, T("measuring the route to %s, this can take a minute ...\n"), host.c_str());
    const Result<net::Route> route = net::traceRoute(host, {});
    if (!route.ok()) {
        std::fprintf(stderr, T("error: route to %s: %s\n"), host.c_str(), route.error().message.c_str());
        return kExitFailed;
    }
    std::printf("%s (%s)\n", host.c_str(), net::addressText(route.value().destination).c_str());
    for (const net::RouteHop& hop : route.value().hops) {
        if (hop.address.empty()) {
            std::printf("%3u  *\n", static_cast<unsigned>(hop.ttl));
            continue;
        }
        const std::string name = net::reverseName(hop.address);
        std::printf("%3u  %-39s %5u ms%s%s%s\n", static_cast<unsigned>(hop.ttl), net::addressText(hop.address).c_str(),
                    static_cast<unsigned>(hop.rtt_ms), name.empty() ? "" : "  [", name.c_str(), name.empty() ? "" : "]");
    }
    if (!route.value().reached) std::printf("%s", T("the destination did not answer; routers behind the last line are unknown\n"));
    return kExitOk;
}

int Program::punch() {
    if (arguments.positional.size() != 1) return usage(T("punch <device>"));
    if (const int account = requireAccount(); account != kExitOk) return account;
    if (const int connected = connect(); connected != kExitOk) return connected;
    const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;
    std::fprintf(stderr, T("testing the direct path to %s, this takes about 15 s ...\n"), target->name.c_str());
    const ap::device::PunchReport report = ap::device::punchDevice(*device, target->device_id);
    const auto list = [](const std::vector<net::Endpoint>& endpoints) {
        std::string text;
        for (const net::Endpoint& endpoint : endpoints) text += (text.empty() ? "" : ", ") + endpoint.text();
        return text.empty() ? std::string("-") : text;
    };
    if (!report.error.empty()) {
        std::fprintf(stderr, T("error: direct path test: %s\n"), report.error.c_str());
        return 1;
    }
    std::printf(T("this computer:  %s\n"), list(report.mine).c_str());
    std::printf(T("other computer: %s\n"), list(report.theirs).c_str());
    if (!report.mapped) std::printf("%s", T("the relay did not answer on UDP 3478: the outside address here is unknown\n"));
    if (report.result.connected)
        std::printf(T("direct path WORKS: %s, answer in %u ms (sent %u, received %u)\n"), report.result.peer.text().c_str(),
                    report.result.rtt_ms, report.result.sent, report.result.received);
    else
        std::printf(T("direct path does NOT work (sent %u, received %u%s)\n"), report.result.sent, report.result.received,
                    report.result.heard ? T(", their packets arrive here, ours do not arrive there") : "");
    return report.result.connected ? 0 : 1;
}

int Program::route() {
    if (!arguments.route_device.empty()) {
        if (!arguments.positional.empty()) return usage(T("route [host] | route --device <device>"));
        if (const int account = requireAccount(); account != kExitOk) return account;
        if (const int connected = connect(); connected != kExitOk) return connected;
        const std::optional<ap::device::DeviceRecord> target = findDevice(arguments.route_device);
        if (!target.has_value()) return kExitFailed;
        const Result<ap::transport::RelayAddress> relay = ap::transport::RelayAddress::parse(device->status().settings.relay);
        if (relay.ok()) {
            std::printf(T("Relay route (%s):\n"), relay.value().host.c_str());
            (void)printRoute(relay.value().host);
        }
        std::printf(T("Direct path (P2P) to %s:\n"), target->name.c_str());
        const ap::device::PunchReport report = ap::device::punchDevice(*device, target->device_id);
        if (!report.error.empty()) {
            std::printf(T("  path: relay (%s)\n"), report.error.c_str());
            return kExitOk;
        }
        if (report.result.connected) {
            std::printf(T("  path: direct (%s, %u ms)\n"), report.result.peer.text().c_str(), report.result.rtt_ms);
            const std::string peer_ip = net::addressText(report.result.peer.address);
            if (!peer_ip.empty()) (void)printRoute(peer_ip);
        } else {
            std::printf("%s", T("  path: relay (direct path unavailable)\n"));
        }
        return kExitOk;
    }
    if (arguments.positional.size() > 1) return usage(T("route [host] | route --device <device>"));
    if (!arguments.positional.empty()) return printRoute(arguments.positional[0]);
    const Result<ap::transport::RelayAddress> relay = ap::transport::RelayAddress::parse(device->status().settings.relay);
    if (!relay.ok()) {
        std::fprintf(stderr, "%s", T("error: the relay is not set (apssh --relay <name> ...) - give a host: apssh route <host>\n"));
        return kExitFailed;
    }
    return printRoute(relay.value().host);
}

// Nativni desktopove rozhrani apssh gui nad ithaca::gui.
int Program::gui(int argc, char** argv) {
    if (!arguments.positional.empty()) {
#if defined(APSSH_ENABLE_TEST_HOOKS)
        return usage("gui [--no-connect] [--hidden] [--frames N] [--screenshot <file>]");
#else
        return usage("gui [--no-connect]");
#endif
    }
#if !defined(APSSH_WITH_GUI)
    (void)argc;
    (void)argv;
    std::fprintf(stderr, "error: this program is built without desktop GUI (APSSH_WITH_GUI=OFF)\n");
    return kExitUsage;
#else
    gui_app::GuiController::Options ctrl_opts;
    ctrl_opts.auto_connect = !arguments.no_connect;
#  if defined(APSSH_ENABLE_TEST_HOOKS)
    std::string test_password = environmentValue("APSSH_TEST_ACCESS_PASSWORD");
    const bool has_test_pw = std::getenv("APSSH_TEST_ACCESS_PASSWORD") != nullptr;   // NOLINT(concurrency-mt-unsafe)
    if (has_test_pw) {
        ctrl_opts.test_access_password = test_password;
        crypto::secureZero(test_password.data(), test_password.size());
#    if defined(_WIN32)
        (void)_putenv_s("APSSH_TEST_ACCESS_PASSWORD", "");
        SetEnvironmentVariableW(L"APSSH_TEST_ACCESS_PASSWORD", nullptr);
#    else
        (void)unsetenv("APSSH_TEST_ACCESS_PASSWORD");
#    endif
        std::fprintf(stderr, "%s",
                     T("WARNING: APSSH_TEST_ACCESS_PASSWORD - passwords of commands from my devices are verified by a TEST verifier, not the system (tests only)\n"));
    }
    if (!arguments.hidden && arguments.frames == 0 && arguments.screenshot.empty()) {
        askProxyPassword();
    }
#  else
    askProxyPassword();
#  endif
    Result<std::unique_ptr<gui_app::GuiController>> controller =
        gui_app::GuiController::open(*device, std::move(ctrl_opts));
    if (!controller.ok()) {
        return report(T("the interface service"), controller.error(), kExitUsage);
    }

    ithaca::gui::AppSpec spec = gui_app::defaultGuiAppSpec(device->status().directory);
#  if defined(APSSH_ENABLE_TEST_HOOKS)
    spec.hidden = arguments.hidden;
#  endif
    gui_app::GuiController* raw_ctrl = controller.value().get();
    const int exit_code = ithaca::gui::runApp(
        spec,
        [raw_ctrl](ithaca::gui::AppServices& services) {
            return std::make_unique<gui_app::ApsshGuiApp>(services, *raw_ctrl);
        },
        argc, argv);
    controller.value()->shutdown();
    return exit_code;
#endif
}

int Program::resetAccount() {
    if (device->status().registration == ap::profile::RegistrationState::Unregistered) {
        std::printf("%s", T("The profile has no account.\n"));
        return kExitOk;
    }
    if (!arguments.yes) {
        std::printf("%s", T("The profile will lose the account (user key and device list); the other devices of the account will keep it in their list.\n"));
        if (!confirm(T("Really delete the account from the profile? [y/N]: "))) {
            return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
        }
    }
    const Status cleared = device->resetAccount();
    if (!cleared.ok()) return report(T("deleting the account"), cleared, kExitProfile);
    std::printf("%s", T("The account has been deleted from the profile.\n"));
    return kExitOk;
}

int Program::forgetServiceKey() {
    const Status forgotten = device->forgetServiceKey();
    if (!forgotten.ok()) return report(T("service key"), forgotten, kExitFailed);
    std::printf("%s", T("The pinned service key is forgotten; the next connection pins the key the relay shows.\n"));
    return kExitOk;
}

int deleteProfileKeysCommand(const Arguments& arguments) {
    if (!arguments.positional.empty()) return usage("delete-keys [--yes]");
    const std::string directory = arguments.profile.empty() ? defaultProfile() : arguments.profile;
    if (directory.empty()) {
        return report(T("deleting device keys"), makeError(ErrorCode::InvalidArgument, "profile directory is empty"), kExitProfile);
    }
    const Status probe = checkProfileUnlocked(directory);
    if (!probe.ok() && probe.code == ErrorCode::Busy) {
        std::fprintf(stderr, T("error: %s\n"), T("the profile is open in another process (is apssh already running on the same folder?)"));
        return kExitProfile;
    }
    if (!arguments.yes) {
        if (!confirm(T("Really permanently delete the device keys of this profile from the OS keystore? [y/N]: "))) {
            return apssh_cli::stopSignal() != 0 ? signalExitCode() : kExitFailed;
        }
    }
    Result<std::string> profile_id = crypto::PlatformDeviceKeys::profileIdFromDirectory(directory);
    if (!profile_id.ok()) return report(T("deleting device keys"), profile_id.error(), kExitProfile);
    crypto::PlatformDeviceKeys::Options key_opts;
    key_opts.service_name = kKeystoreServiceName;
    key_opts.account_or_profile_id = profile_id.take();
    key_opts.metadata_dir = directory;
    const Status deleted = crypto::PlatformDeviceKeys::deleteKeys(key_opts);
    if (!deleted.ok()) return report(T("deleting device keys"), deleted, kExitProfile);
    std::printf("%s", T("The device keys of the profile have been deleted from the OS keystore.\n"));
    return kExitOk;
}

}  // namespace

int main(int argc, char** argv) {
    apssh_cli::installSignalHandlers();
    // Vystup jde i do roury (testy, skripty): kazdy radek hned.
    std::setvbuf(stdout, nullptr, _IONBF, 0);
#if defined(_WIN32)
    // Texty jsou v UTF-8 (cestina s diakritikou); konzole je tak i zobrazi.
    SetConsoleOutputCP(CP_UTF8);
#endif
    registerCzech();
    // Jazyk do otevreni profilu (chyby argumentu): --lang, jinak APSSH_LANGUAGE.
    for (int index = 1; index + 1 < argc; ++index) {
        if (std::string(argv[index]) == "--lang") useLanguage(argv[index + 1]);
    }
    if (std::string language = environmentValue("APSSH_LANGUAGE"); !language.empty()) {
        bool given = false;
        for (int index = 1; index < argc; ++index) given = given || std::string(argv[index]) == "--lang";
        if (!given) useLanguage(language);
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
    const bool known = command == "setup" || command == "status" || command == "register" || command == "device-add" ||
                       command == "approve" || command == "devices" || command == "rename" || command == "revoke" ||
#if defined(APSSH_ENABLE_TEST_HOOKS)
                       command == "connect" ||
#endif
                       command == "listen" || command == "exec" || command == "shell" || command == "gui" ||
                       command == "reset-account" || command == "delete-keys" || command == "forget-service-key" ||
                       command == "route" || command == "punch";
    if (!known) return usage(formatted(T("unknown command: %s"), command));
    // `route <pocitac>` nepotrebuje profil, takze jde pustit i vedle bezici `apssh gui`.
    if (command == "route" && program.arguments.route_device.empty() && program.arguments.positional.size() == 1)
        return printRoute(program.arguments.positional[0]);
    if (command == "delete-keys")
        return deleteProfileKeysCommand(program.arguments);
    const int opened = program.open();
    if (opened != kExitOk) return opened;

    int result = kExitUsage;
    if (command == "setup") result = program.setup();
    else if (command == "status") result = program.status();
    else if (command == "register") result = program.registerAccount();
    else if (command == "device-add") result = program.deviceAdd();
    else if (command == "approve") result = program.approve();
    else if (command == "devices") result = program.devices();
    else if (command == "rename") result = program.changeList(false);
    else if (command == "revoke") result = program.changeList(true);
#if defined(APSSH_ENABLE_TEST_HOOKS)
    else if (command == "connect") result = program.connectTo();
#endif
    else if (command == "listen") result = program.listen();
    else if (command == "exec") result = program.exec();
    else if (command == "shell") result = program.shell();
    else if (command == "route") result = program.route();
    else if (command == "punch") result = program.punch();
    else if (command == "gui") result = program.gui(argc, argv);
    else if (command == "reset-account") result = program.resetAccount();
    else if (command == "forget-service-key") result = program.forgetServiceKey();
    program.device.reset();   // radne bye a zapis logu pred koncem
    return result;
}
