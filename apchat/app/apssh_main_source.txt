// @component examples
// @purpose   Radkovy program apssh: cely prubeh zarizeni proti skutecnemu relay nad fasadou apssh_device - stav, registrace, pridani a schvaleni zarizeni, seznam, prejmenovani, odvolani, spojeni s merenim, naslouchani (echo), prikaz na jinem zarizeni (exec), chat a webove rozhrani (gui).
// @depends   core, util, crypto, apssh_secure, apssh_chat, apssh_device, apssh_identity, apssh_access, apssh_local_ui, net, apssh_transport
// @thread    main
//
// Pouziti:
//   apssh [volby] <prikaz> [argumenty]
//
// Prikazy:
//   status                         profil, ucet, pripnuty klic sluzby a (je-li zadan relay) stav spojeni
//   register <e-mail>              zalozi ucet (prvni zarizeni); kod z telefonu se cte z klavesnice
//   device-add <e-mail>            prida toto zarizeni k uctu; kod z telefonu a potvrzeni parovaciho kodu z klavesnice
//   approve                        ceka na zadost jineho zarizeni a po potvrzeni parovaciho kodu ji schvali
//   devices                        zarizeni uctu a jejich stav
//   rename <zarizeni> <jmeno>      nove jmeno zarizeni v uctu
//   revoke <zarizeni>              odvola zarizeni z uctu (pta se na potvrzeni)
//   connect <zarizeni> --size N    posle N bajtu, ceka je zpet (protejsek: apssh listen) a zmeri prenos
//   connect <zarizeni> --send <soubor>   totez s obsahem souboru
//   connect <zarizeni> --echo      radky z klavesnice posila protejsku a vypisuje, co se vratilo
//   listen                         prijima relace jinych zarizeni uctu a vraci jim, co poslou (echo)
//   listen --allow-exec            navic prijima vzdalene prikazy (apssh exec); bez volby je odmita
//   route [pocitac]                routery na ceste k relay (nebo k pocitaci) s adresou, jmenem a odezvou
//   shell <zarizeni>               interaktivni terminal na zarizeni uctu jako ssh (protejsek: listen --allow-exec nebo gui)
//   exec <zarizeni> -- <prikaz>    vykona prikaz na zarizeni uctu (protejsek: apssh listen --allow-exec);
//                                  vystup prikazu jde na stdout / stderr, navratovy kod je kod prikazu
//   gui [--port N] [--no-browser] [--no-connect]
//                                  webove rozhrani: mistni sluzba na 127.0.0.1, vypise odkaz s tokenem
//                                  sezeni a otevre vychozi prohlizec; konec Ctrl+C
//   reset-account                  smaze ucet z profilu (identita zarizeni zustava; pta se na potvrzeni)
//   forget-service-key             zapomene pripnuty klic sluzby relay (jen profil bez uctu)
//   chat                           konverzace s poctem neprectenych a stav chatu (bez relay)
//   chat on | off                  zapne (zalozi <profil>/apssh.chat) / vypne chat (bez relay)
//   chat <cil>                     interaktivne: radek z klavesnice = zprava, prichozi se vypisuji; konec Ctrl+D (Windows Ctrl+Z)
//   chat <cil> [--timeout S] -- <text>   posle jednu zpravu a ceka na doruceni: 0 = doruceno,
//                                  5 = ulozeno, ale zatim nedoruceno, 1 = neulozeno
//   chat-history <cil> [--limit N] poslednich N zprav (vychozi 20), bez relay
//   chat-delete <cil> [--yes]      smaze mistni kopii konverzace (uvolni misto); <cil> smi byt i id konverzace (32 hex)
//                                  <cil> = "notes" (Poznamky) nebo zarizeni jako u ostatnich prikazu
//
// Volby:
//   --profile <slozka>   slozka profilu (jinak promenna ITHACA_CONFIG_DIR, jinak vychozi slozka uzivatele)
//   --direct auto|off    prima cesta mezi zarizenimi (UDP); vychozi auto; ulozi se
//   --proxy <p>          HTTP proxy k relay: auto (vychozi), none, http://[uzivatel@]host:port; ulozi se
//   --relay <jmeno>      adresa relay, napr. relay.example.org nebo relay.example.org:8443; ulozi se do profilu
//   --realm <realm>      realm (vychozi "apssh"); ulozi se do profilu
//   --name <jmeno>       jmeno tohoto zarizeni (jen dokud nema ucet); ulozi se do profilu
//   --lang <en|cs>       jazyk textu programu i rozhrani gui; ulozi se do profilu
//   --timeout <s>        mez jednoho kroku se siti (vychozi 30)
//   --wait <s>           jak dlouho approve / listen cekaji na zadost (vychozi: approve 600, listen bez meze)
//   --once               listen: skonci po prvni relaci
//   --yes                revoke / reset-account: neptat se na potvrzeni
//   --allow-exec         listen: povoli vzdalene prikazy (vychozi: zakazano)
//   --end-access         exec: po prikazu zrusi na cili povoleni tohoto zarizeni (priste znovu heslo)
//   --port <N>           gui: port rozhrani (vychozi 0 = vybere system); naslouchani je vzdy jen 127.0.0.1
//   --no-browser         gui: neotevirat prohlizec
//   --no-connect         gui: po startu se nepripojovat k relay
//   --limit <N>          chat-history: pocet zprav (vychozi 20)
//
// Jazyk: texty programu jsou anglicky; cestina volbou. Plati prvni, co je zadano: --lang (a ulozi
// se do profilu), promenna prostredi APSSH_LANGUAGE, nastaveni profilu "language", jinak anglictina.
// Stroji ctene vystupy (navratove kody, jmena stavu jako "registered") se jazykem nemeni.
//
// <zarizeni> = jmeno zarizeni ze seznamu, nebo zacatek jeho device_id (aspon 6 znaku hex).
// Kody z telefonu a potvrzeni se ctou ze standardniho vstupu - nikdy z argumentu - a nikam se
// nezapisuji. Log protokolu: <profil>/apssh.log.
// Navratovy kod: 0 = hotovo, 1 = operace selhala nebo byla odmitnuta, 2 = spatne argumenty,
// 3 = spojeni s relay, 4 = profil, 5 = vyprsel cas.
//
// exec: prikaz vykona shell uctu, pod kterym na cili bezi `apssh listen` (Windows PowerShell, jinde
// shell uctu). Cil chce pri prvnim prikazu HESLO TOHO UCTU; pak ma toto zarizeni povoleni, dokud na
// cili bezi `apssh listen` (nebo do --end-access). Heslo se cte z klavesnice bez zobrazeni (neni-li
// vstup klavesnice, jako prvni radek standardniho vstupu) - nikdy z argumentu ani z promenne
// prostredi - a nikam se neuklada. Tri spatna hesla = 15 minut blokace. Navratovy kod exec:
// kod prikazu na cili; 255 = prikaz se nevykonal (spojeni, heslo, zakaz na cili); 2 = spatne argumenty.
// gui: rozhrani ovlada zarizeni - odkaz nese token sezeni (jen ve fragmentu #token=, prohlizec ho
// serveru neposila); bez tokenu API nic nevykona. Spousteni prikazu z mych zarizeni je po startu
// vypnute a zapina se v rozhrani (jen v pameti, restart ho vypne).
// Jen pro testy: promenna APSSH_TEST_ROOT_FILE = soubor s korenovym certifikatem, kteremu se veri
// misto uloziste systemu; APSSH_TEST_ACCESS_PASSWORD (jen gui) = hesla prikazu z mych zarizeni
// overuje testovaci overovac knihovny, ne system. Program na obe upozorni na chybovem vystupu.
#include <ithaca/apssh/chat/chat_frames.h>
#include <ithaca/apssh/chat/chat_service.h>
#include <ithaca/apssh/device/device.h>
#include <ithaca/apssh/identity/device_list.h>
#include <ithaca/apssh/local_ui/local_service.h>
#include <ithaca/apssh/local_ui/local_ui.h>
#include <ithaca/apssh/secure/fingerprint.h>
#include <ithaca/core/result.h>
#include <ithaca/crypto/secret_bytes.h>
#include <ithaca/crypto/tls.h>
#include <ithaca/util/i18n.h>
#include <ithaca/net/route.h>
#include <ithaca/apssh/device/punch.h>
#include <ithaca/apssh/device/route_share.h>
#include <ithaca/apssh/transport/relay_address.h>

#if defined(ITHACA_APSSH_WITH_SSH)
#  include "console.h"
#endif
#if defined(ITHACA_APSSH_WITH_SSH)
#  include <ithaca/apssh/access/remote_access.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <fstream>
#include <functional>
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
#  include <fcntl.h>
#  include <io.h>
#  include <windows.h>
#  include <shellapi.h>
#else
#  include <spawn.h>
#  include <sys/wait.h>
#  include <termios.h>
#  include <unistd.h>
extern char** environ;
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

constexpr const char* kApplication = "apsshtest";
constexpr const char* kRemoteApplication = "apssh";   // relace vzdaleneho pristupu (access::kApplication)
constexpr size_t kSendChunk = 64 * 1024;

using Clock = std::chrono::steady_clock;

// ---- Jazyk -------------------------------------------------------------------------------------------

// Text pro uzivatele: anglictina je klic (util::i18n), cestinu vrati tr() po setLang(Cz).
const char* T(const char* en) { return util::i18n::tr(en); }

// Ceske texty programu. Klic musi byt PRESNE anglicky text z kodu (vcetne \n a %s); chybejici
// preklad zustane anglicky.
constexpr std::pair<const char*, const char*> kCzech[] = {
    {"error: %s\n", "chyba: %s\n"},
    {"error: %s: %s\n", "chyba: %s: %s\n"},
    {"usage: apssh [--profile <folder>] [--relay <name>] [--realm <realm>] [--name <name>] [--lang en|cs] [--proxy <p>] [--direct auto|off]\n"
     "             [--timeout <s>] [--wait <s>] <command> [arguments]\n"
     "commands:\n"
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
     "  gui [--port N] [--no-browser] [--no-connect]   web interface on 127.0.0.1 (opens the browser)\n"
     "  reset-account [--yes]           delete the account from the profile\n"
     "  route [host]                    routers on the way to the relay (or to the given host)\n"
     "  punch <device>                  test whether a direct path (UDP through NAT) to the device works\n"
     "  forget-service-key              forget the pinned service key of the relay\n"
     "  chat [on | off]                 conversations and unread counts / turn the chat on or off\n"
     "  chat <target> [-- <text>]       chat interactively, or send one message and wait for delivery\n"
     "  chat-history <target> [--limit N]   last messages (<target> = notes or a device)\n"
     "  chat-delete <target> [--yes]    delete the local copy of a conversation (<target> may be a conversation id)\n",
     "použití: apssh [--profile <složka>] [--relay <jméno>] [--realm <realm>] [--name <jméno>] [--lang en|cs] [--proxy <p>] [--direct auto|off]\n"
     "               [--timeout <s>] [--wait <s>] <příkaz> [argumenty]\n"
     "příkazy:\n"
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
     "  gui [--port N] [--no-browser] [--no-connect]   webové rozhraní na 127.0.0.1 (otevře prohlížeč)\n"
     "  reset-account [--yes]           smaže účet z profilu\n"
     "  route [počítač]                 routery na cestě k relay (nebo k zadanému počítači)\n"
     "  punch <zařízení>                vyzkouší, jestli funguje přímá cesta (UDP přes NAT) k zařízení\n"
     "  forget-service-key              zapomene připnutý klíč služby relay\n"
     "  chat [on | off]                 konverzace a počty nepřečtených / zapne nebo vypne chat\n"
     "  chat <cíl> [-- <text>]          interaktivní chat, nebo pošle jednu zprávu a čeká na doručení\n"
     "  chat-history <cíl> [--limit N]  poslední zprávy (<cíl> = notes nebo zařízení)\n"
     "  chat-delete <cíl> [--yes]       smaže místní kopii konverzace (<cíl> smí být i id konverzace)\n"},
    {"Chat is on.\n", "Chat je zapnutý.\n"},
    {"Chat is off.\n", "Chat je vypnutý.\n"},
    {"Chat is off. Turn it on with: apssh chat on\n", "Chat je vypnutý. Zapni ho: apssh chat on\n"},
    {"Notes (all my devices)", "Poznámky (všechna má zařízení)"},
    {"%s – unread %llu\n", "%s – nepřečteno %llu\n"},
    {"%s – archived\n", "%s – archivováno\n"},
    {"me", "já"},
    {"Chat with '%s'. Type a message and press Enter; end with Ctrl+D (Ctrl+Z on Windows).\n",
     "Chat s '%s'. Napiš zprávu a stiskni Enter; konec Ctrl+D (na Windows Ctrl+Z).\n"},
    {"(%s is typing)\n", "(%s píše)\n"},
    {"Delivered.\n", "Doručeno.\n"},
    {"Not delivered yet; it will be delivered when the device is online and apssh runs on both.\n",
     "Zatím nedoručeno; doručí se, až bude zařízení online a apssh poběží na obou.\n"},
    {"error: unknown conversation '%s'\n", "chyba: neznámá konverzace '%s'\n"},
    {"error: the message is empty, too long (at most 8192 bytes) or contains control characters\n",
     "chyba: zpráva je prázdná, příliš dlouhá (nejvýš 8192 bajtů) nebo obsahuje řídicí znaky\n"},
    {"error: the chat store cannot be opened: %s\n", "chyba: úložiště chatu nejde otevřít: %s\n"},
    {"The chat store was damaged and has been moved aside to %s; the history will be synchronised again from your other devices.\n",
     "Úložiště chatu bylo poškozené a je odložené jako %s; historie se znovu stáhne z tvých ostatních zařízení.\n"},
    {"error: the chat cannot send: %s\n", "chyba: chat nemůže poslat: %s\n"},
    {"error: the chat store: %s (%s)\n", "chyba: úložiště chatu: %s (%s)\n"},
    {"chat history", "historie chatu"},
    {"The local copy of the conversation will be deleted; messages of devices in the account come back from your other devices.\n",
     "Místní kopie konverzace se smaže; zprávy zařízení účtu se znovu stáhnou z tvých ostatních zařízení.\n"},
    {"Really delete it? [y/N]: ", "Opravdu smazat? [a/N]: "},
    {"deleting the conversation", "mazání konverzace"},
    {"The conversation has been deleted.\n", "Konverzace je smazaná.\n"},
    {"wrong option or its value: %s", "špatná volba nebo její hodnota: %s"},
    {"unknown command: %s", "neznámý příkaz: %s"},
    {"--lang must be en or cs", "--lang musí být en nebo cs"},
    {"WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n",
     "POZOR: APSSH_TEST_ROOT_FILE – certifikát relay se ověřuje testovacím kořenem, ne úložištěm systému\n"},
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
    {"Listening as '%s'. Quit: Ctrl+C.\n", "Naslouchám jako '%s'. Ukončení: Ctrl+C.\n"},
    {"remote access service", "služba vzdáleného přístupu"},
    {"Remote commands are ALLOWED: they run under the account '%s'; a calling device enters your access password the first time.\n",
     "Vzdálené příkazy jsou POVOLENÉ: vykonávají se pod účtem '%s'; volající zařízení zadá poprvé tvé přístupové heslo.\n"},
    {"Access password other devices must enter to run commands here (not the system password, at least 6 characters): ",
     "Přístupové heslo, které budou ostatní zařízení zadávat před spuštěním příkazu (ne heslo do systému, aspoň 6 znaků): "},
    {"Repeat the access password: ", "Přístupové heslo znovu: "},
    {"Access password for this computer (the web page and your other devices will ask for it; not the system password, at least 6 characters): ",
     "Přístupové heslo k tomuto počítači (bude ho chtít webová stránka i tvá další zařízení; ne heslo do systému, aspoň 6 znaků): "},
    {"error: the two passwords differ or are shorter than 6 characters\n", "chyba: hesla se liší nebo jsou kratší než 6 znaků\n"},
    {"SSH host key: %s\n", "Klíč hostitele SSH: %s\n"},
    {"WARNING: the account password cannot be verified on this system (verifier '%s') - remote commands will be refused\n",
     "POZOR: heslo účtu na tomto systému nejde ověřit (ověřovač '%s') – vzdálené příkazy budou odmítnuty\n"},
    {"error: this program is built without SSH (ITHACA_LIB_WITH_APSSH_SSH) - it cannot run remote commands\n",
     "chyba: tento program je sestaven bez SSH (ITHACA_LIB_WITH_APSSH_SSH) – vzdálené příkazy neumí\n"},
    {"error: no session came\n", "chyba: žádná relace nepřišla\n"},
    {"Incoming session from '%s' (%s).\n", "Příchozí relace od '%s' (%s).\n"},
    {"error: the remote access session cannot be served: %s\n", "chyba: relaci vzdáleného přístupu nejde obsloužit: %s\n"},
    {"Remote command refused (listen runs without --allow-exec).\n", "Vzdálený příkaz odmítnut (listen běží bez --allow-exec).\n"},
    {"Remote access session refused.\n", "Relace vzdáleného přístupu odmítnuta.\n"},
    {"error: the session cannot be accepted: %s\n", "chyba: relaci nejde přijmout: %s\n"},
    {"Connection to the relay: %s (%s)\n", "Spojení s relay: %s (%s)\n"},
    {"exec <device> [--end-access] -- <command>", "exec <zařízení> [--end-access] -- <příkaz>"},
    {"The password does not match.\n", "Heslo nesouhlasí.\n"},
    {"error: device '%s' does not allow remote commands (on the target: apssh listen --allow-exec)\n",
     "chyba: zařízení '%s' vzdálené příkazy nepovoluje (na cíli: apssh listen --allow-exec)\n"},
    {"error: the target wants the account password and none was entered\n", "chyba: cíl chce heslo účtu a žádné nebylo zadáno\n"},
    {"error: the password does not match\n", "chyba: heslo nesouhlasí\n"},
    {"error: the operating system of the target says its account is locked\n", "chyba: systém cíle hlásí, že jeho účet je zamčený\n"},
    {"error: the password or the account on the target has expired - change it at the target first\n",
     "chyba: heslo nebo účet na cíli vypršel – nejdřív ho na cíli změňte\n"},
    {"error: the account on the target may not sign in this way (system policy of the target)\n",
     "chyba: účet na cíli se takto přihlásit nesmí (pravidla systému cíle)\n"},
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
    {"WARNING: APSSH_TEST_ACCESS_PASSWORD - passwords of commands from my devices are verified by a TEST verifier, not the system (tests only)\n",
     "varování: APSSH_TEST_ACCESS_PASSWORD – hesla příkazů z mých zařízení ověřuje TESTOVACÍ ověřovač, ne systém (jen pro testy)\n"},
    {"shell <device>", "shell <zařízení>"},
    {"route [host]", "route [počítač]"},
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
    {"The connection goes through the proxy %s.\n", "Spojení jde přes proxy %s.\n"},
    {"error: the relay is not set (apssh --relay <name> ...) - give a host: apssh route <host>\n",
     "chyba: relay není nastaven (apssh --relay <jméno> ...) - zadej počítač: apssh route <počítač>\n"},
    {"measuring the route to %s, this can take a minute ...\n", "měřím cestu k %s, může to trvat i minutu ...\n"},
    {"error: route to %s: %s\n", "chyba: cesta k %s: %s\n"},
    {"the destination did not answer; routers behind the last line are unknown\n",
     "cíl neodpověděl; routery za posledním řádkem nejsou známé\n"},
    {"the interface service", "služba rozhraní"},
    {"the interface cannot start", "rozhraní nejde spustit"},
    {"apssh: profile %s\n", "apssh: profil %s\n"},
    {"apssh: interface running at %s\n", "apssh: rozhraní běží na %s\n"},
    {"apssh: the link carries the session token - do not share it. Quit: Ctrl+C.\n",
     "apssh: odkaz nese token sezení – nesdílej ho. Konec: Ctrl+C.\n"},
    {"warning: the browser could not be opened - open the link yourself\n", "varování: prohlížeč nejde otevřít – otevři odkaz sám\n"},
    {"apssh: end\n", "apssh: konec\n"},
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

// ---- Argumenty ---------------------------------------------------------------------------------------

struct Arguments {
    std::string              profile;
    std::string              relay;
    std::string              proxy;
    std::string              direct;
    std::string              realm;
    std::string              name;
    std::string              language;         // --lang; prazdne = nezadano
    int                      timeout_s = 30;
    int                      wait_s = -1;      // -1 = vychozi podle prikazu
    int                      port = 0;         // gui
    bool                     once = false;
    bool                     yes = false;
    bool                     echo = false;
    bool                     allow_exec = false;
    bool                     end_access = false;
    bool                     no_browser = false;
    bool                     no_connect = false;
    std::string              remote_command;   // exec: vse za "--"
    std::string              send_file;
    long long                size = -1;
    long long                limit = 20;       // chat-history
    bool                     have_text = false;   // chat: zadano "--" (text zpravy je v remote_command)
    std::string              command;
    std::vector<std::string> positional;
};

int usage(const std::string& problem = std::string()) {
    if (!problem.empty()) std::fprintf(stderr, T("error: %s\n"), problem.c_str());
    std::fprintf(stderr, "%s",
                 T("usage: apssh [--profile <folder>] [--relay <name>] [--realm <realm>] [--name <name>] [--lang en|cs] [--proxy <p>] [--direct auto|off]\n"
                   "             [--timeout <s>] [--wait <s>] <command> [arguments]\n"
                   "commands:\n"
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
                   "  gui [--port N] [--no-browser] [--no-connect]   web interface on 127.0.0.1 (opens the browser)\n"
                   "  reset-account [--yes]           delete the account from the profile\n"
                   "  route [host]                    routers on the way to the relay (or to the given host)\n"
     "  punch <device>                  test whether a direct path (UDP through NAT) to the device works\n"
                   "  forget-service-key              forget the pinned service key of the relay\n"
                   "  chat [on | off]                 conversations and unread counts / turn the chat on or off\n"
                   "  chat <target> [-- <text>]       chat interactively, or send one message and wait for delivery\n"
                   "  chat-history <target> [--limit N]   last messages (<target> = notes or a device)\n"
                   "  chat-delete <target> [--yes]    delete the local copy of a conversation (<target> may be a conversation id)\n"));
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
        if (argument == "--" && (out.command == "exec" || out.command == "chat")) {
            out.have_text = true;
            // Vse za "--" je prikaz pro cil (slova spojena mezerou, jako u ssh).
            for (++index; index < argc; ++index) {
                if (!out.remote_command.empty()) out.remote_command += ' ';
                out.remote_command += argv[index];
            }
            break;
        }
        if (argument == "--profile") ok = value(out.profile);
        else if (argument == "--relay") ok = value(out.relay);
        else if (argument == "--realm") ok = value(out.realm);
        else if (argument == "--name") ok = value(out.name);
        else if (argument == "--proxy") ok = value(out.proxy);
        else if (argument == "--direct") ok = value(out.direct);
        else if (argument == "--lang") ok = value(out.language) && (out.language == "en" || out.language == "cs");
        else if (argument == "--send") ok = value(out.send_file);
        else if (argument == "--timeout") { ok = number(parsed) && parsed > 0 && parsed <= 86400; out.timeout_s = static_cast<int>(parsed); }
        else if (argument == "--wait") { ok = number(parsed) && parsed <= 86400 * 30; out.wait_s = static_cast<int>(parsed); }
        else if (argument == "--size") { ok = number(parsed) && parsed > 0; out.size = parsed; }
        else if (argument == "--limit") { ok = number(parsed) && parsed > 0 && parsed <= 100000; out.limit = parsed; }
        else if (argument == "--port") { ok = number(parsed) && parsed <= 65535; out.port = static_cast<int>(parsed); }
        else if (argument == "--once") out.once = true;
        else if (argument == "--yes") out.yes = true;
        else if (argument == "--echo") out.echo = true;
        else if (argument == "--allow-exec") out.allow_exec = true;
        else if (argument == "--end-access") out.end_access = true;
        else if (argument == "--no-browser") out.no_browser = true;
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

// Radek ze standardniho vstupu bez koncovych mezer; nullopt = vstup skoncil.
std::optional<std::string> readLine(const char* prompt) {
    std::printf("%s", prompt);
    std::fflush(stdout);
    std::string line;
    if (!std::getline(std::cin, line)) return std::nullopt;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    return line;
}

// `shell`: za heslem z roury nasleduje vstup terminalu, proto se heslo cte po jednom bajtu primo ze
// systemu (vyrovnavaci pamet knihovny by cast vstupu spolkla).
bool g_password_byte_by_byte = false;

bool readLineByByte(std::string& line) {
    line.clear();
    for (;;) {
        char byte = 0;
#if defined(_WIN32)
        DWORD count = 0;
        if (ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &count, nullptr) == 0 || count == 0) break;
#else
        if (::read(STDIN_FILENO, &byte, 1) != 1) break;
#endif
        if (byte == '\n') return true;
        line.push_back(byte);
    }
    return !line.empty();
}

// Heslo bez zobrazeni: z klavesnice (konzole / terminal), jinak radek standardniho vstupu.
// Vyzva jde na chybovy vystup (standardni vystup patri vystupu prikazu). nullopt = zadne heslo.
std::optional<crypto::SecretBytes> readPassword(const std::string& prompt) {
    std::fprintf(stderr, "%s", prompt.c_str());
    std::fflush(stderr);
#if defined(_WIN32)
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD        mode = 0;
    if (input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &mode) != 0) {
        wchar_t wide[512];
        DWORD   count = 0;
        SetConsoleMode(input, (mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT)) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
        const BOOL read = ReadConsoleW(input, wide, 511, &count, nullptr);
        SetConsoleMode(input, mode);
        std::fprintf(stderr, "\n");
        if (read == 0) {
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
#else
    termios   saved{};
    const bool terminal = isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &saved) == 0;
    if (terminal) {
        termios quiet = saved;
        quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
    }
#endif
    std::string line;
    const bool  got = g_password_byte_by_byte ? readLineByByte(line) : static_cast<bool>(std::getline(std::cin, line));
#if !defined(_WIN32)
    if (terminal) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved);
        std::fprintf(stderr, "\n");
    }
#endif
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
void printCode(const secure::Fingerprint& code) {
    const std::string display = secure::fingerprintDisplay(code);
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

const char* linkText(connection::ControlConnection::LinkPhase phase) {
    switch (phase) {
        case connection::ControlConnection::LinkPhase::Connecting: return T("connecting");
        case connection::ControlConnection::LinkPhase::Open:       return T("open");
        case connection::ControlConnection::LinkPhase::Waiting:    return T("waiting for the next attempt");
        case connection::ControlConnection::LinkPhase::Stopped:    return T("stopped");
    }
    return T("stopped");
}

// ---- Prohlizec a Ctrl+C (gui) ------------------------------------------------------------------------

std::atomic<bool> g_interrupted{false};

extern "C" void onInterrupt(int) { g_interrupted.store(true); }

// Otevre odkaz ve vychozim prohlizeci; false = nejde. Na Linuxu a macOS se nastroj (xdg-open / open)
// spusti bez cekani; na jeho konec ceka odpojene vlakno (zadny zombie proces).
bool openBrowser(const std::string& url) {
#if defined(_WIN32)
    const int size = MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, nullptr, 0);
    if (size <= 0) return false;
    std::wstring wide(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, url.c_str(), -1, wide.data(), size);
    const HINSTANCE result = ShellExecuteW(nullptr, L"open", wide.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<intptr_t>(result) > 32;
#else
#  if defined(__APPLE__)
    const char* tool = "open";
#  else
    const char* tool = "xdg-open";
#  endif
    std::string tool_name = tool;
    std::string argument = url;
    char*       arguments[] = {tool_name.data(), argument.data(), nullptr};
    pid_t       child = 0;
    if (posix_spawnp(&child, tool, nullptr, nullptr, arguments, environ) != 0) return false;
    std::thread([child] {
        int status = 0;
        (void)waitpid(child, &status, 0);
    }).detach();
    return true;
#endif
}

// ---- Chat --------------------------------------------------------------------------------------------

// Mistni cas zpravy jako HH:MM.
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

// Text od protejsku pro terminal: ridici znaky C0 (krom tabulatoru), DEL, C1, znaky smeru textu a neplatne
// UTF-8 se nahradi U+FFFD; kazdy novy radek dostane odsazeni `indent`, takze cizi text nepodvrhne vlastni
// radek vypisu (napr. "[12:00] ja: ...").
std::string safeText(std::string_view text, std::string_view indent) {
    static const std::string kReplacement = "\xEF\xBF\xBD";
    std::string              out;
    size_t                   i = 0;
    while (i < text.size()) {
        const auto     byte = static_cast<unsigned char>(text[i]);
        size_t         length = byte < 0x80 ? 1 : (byte >> 5) == 0x6 ? 2 : (byte >> 4) == 0xE ? 3 : (byte >> 3) == 0x1E ? 4 : 0;
        uint32_t       code = length == 1 ? byte : length == 2 ? (byte & 0x1F) : length == 3 ? (byte & 0x0F) : (byte & 0x07);
        bool           valid = length != 0 && i + length <= text.size();
        for (size_t k = 1; valid && k < length; ++k) {
            const auto next = static_cast<unsigned char>(text[i + k]);
            valid = (next & 0xC0) == 0x80;
            code = (code << 6) | (next & 0x3F);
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
        } else if (code < 0x20 || code == 0x7F || (code >= 0x80 && code <= 0x9F) || (code >= 0x202A && code <= 0x202E) ||
                   (code >= 0x2066 && code <= 0x2069)) {
            out += kReplacement;
        } else {
            out.append(text.substr(i, length));
        }
        i += length;
    }
    return out;
}

// Chyby uloziste chatu z udalosti (ostatni udalosti nevypisuje).
void printChatProblems(const Result<std::vector<chat::ChatEvent>>& events) {
    if (!events.ok()) return;
    constexpr std::string_view kQuarantined = "quarantined: ";
    for (const chat::ChatEvent& event : events.value()) {
        const auto* failed = std::get_if<chat::StorageFailed>(&event);
        if (failed == nullptr) continue;
        if (failed->detail.rfind(kQuarantined, 0) == 0) {
            std::printf(T("The chat store was damaged and has been moved aside to %s; the history will be synchronised again from your other devices.\n"),
                        failed->detail.substr(kQuarantined.size()).c_str());
        } else {
            std::fprintf(stderr, T("error: the chat store: %s (%s)\n"), failed->what.c_str(), failed->detail.c_str());
        }
    }
}

// ---- Spolecne kroky ----------------------------------------------------------------------------------

struct Program {
    Arguments                       arguments;
    std::unique_ptr<device::Device> device;

    int timeoutMs() const { return arguments.timeout_s * 1000; }

    // Otevre profil, ulozi volby z radky a nastavi jazyk. 0 = v poradku.
    int open() {
        device::Device::Options options;
        options.directory = arguments.profile;
        options.log_to_profile = true;
        const std::string test_root = environmentValue("APSSH_TEST_ROOT_FILE");
        if (!test_root.empty()) {
            std::ifstream file(test_root, std::ios::binary);
            const std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            Result<crypto::TlsTrust> trust = crypto::TlsTrust::testRoot(bytes);
            if (!trust.ok()) return report("APSSH_TEST_ROOT_FILE", trust.error(), kExitUsage);
            options.transport.trust = trust.take();
            std::fprintf(stderr, "%s", T("WARNING: APSSH_TEST_ROOT_FILE - the relay certificate is verified with a test root, not the system store\n"));
        }
        // Heslo k proxy z prostredi se precte a hned z nej smaze: prikazy z jinych zarizeni prostredi dedi.
        const std::string proxy_password = environmentValue("APSSH_PROXY_PASSWORD");
        forgetEnvironment("APSSH_PROXY_PASSWORD");
        have_proxy_password = !proxy_password.empty();
        Result<std::unique_ptr<device::Device>> opened = device::Device::open(std::move(options));
        if (!opened.ok()) {
            if (opened.error().code == ErrorCode::Busy) {
                std::fprintf(stderr, T("error: %s\n"), T("the profile is open in another process (is apssh already running on the same folder?)"));
                return kExitProfile;
            }
            return report(T("the profile cannot be opened"), opened.error(), kExitProfile);
        }
        device = opened.take();
        const device::DeviceStatus status = device->status();
        const std::pair<const char*, const std::string*> settings[] = {
            {"proxy", &arguments.proxy}, {"direct", &arguments.direct}, {"relay", &arguments.relay}, {"realm", &arguments.realm}, {"name", &arguments.name}, {"language", &arguments.language}};
        for (const auto& [key, value] : settings) {
            if (value->empty()) continue;
            const std::string name = key;
            const std::string current = name == "proxy"    ? status.settings.proxy
                                        : name == "direct" ? status.settings.direct
                                        : name == "relay" ? status.settings.relay
                                        : name == "realm" ? status.settings.realm
                                        : name == "name"  ? status.settings.name
                                                          : status.settings.language;
            if (current == *value) continue;
            const Status stored = device->setSetting(key, *value);
            const std::string option = name == "language" ? std::string("lang") : name;
            if (!stored.ok()) return report(formatted(T("option --%s"), option), stored, kExitUsage);
        }
        // --lang > APSSH_LANGUAGE > nastaveni profilu (promenna prostredi uz nastaveni profilu prepisuje).
        useLanguage(arguments.language.empty() ? device->status().settings.language : arguments.language);
        if (!proxy_password.empty()) device->setProxyPassword(proxy_password);   // az k vyslednemu nastaveni
        return kExitOk;
    }

    // Pripoji se k relay a pocka na vyrizene hello. 0 = v poradku.
    // Heslo k proxy s uzivatelem v nastaveni: jen z terminalu - ze standardniho vstupu by se sebral
    // prvni radek patrici prikazu a odesel by proxy.
    bool have_proxy_password = false;
    void askProxyPassword() {
        if (have_proxy_password || device->status().settings.proxy.find('@') == std::string::npos || !inputIsTerminal()) return;
        const std::optional<crypto::SecretBytes> password = readPassword(T("Password for the HTTP proxy: "));
        if (password) {
            device->setProxyPassword(std::string(reinterpret_cast<const char*>(password->data()), password->size()));
            have_proxy_password = true;
        }
    }

    int connect() {
        askProxyPassword();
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

    // Cte udalosti, dokud `handler` nevrati navratovy kod. Hlida konec spojeni, chybu ulozeni a
    // casovou mez (`limit_ms` < 0 = bez meze). Udalost OperationFailed, kterou handler nevyridi, je chyba.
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
                    std::fprintf(stderr, T("error: the relay refused operation %s: %s"), failed->operation.c_str(), failed->error.c_str());
                    if (failed->retry_after != 0) std::fprintf(stderr, T(" (try again in %u s)"), failed->retry_after);
                    std::fprintf(stderr, "\n");
                    return kExitFailed;
                }
                if (const auto* storage = std::get_if<device::StorageFailed>(&event)) {
                    std::fprintf(stderr, T("error: the change cannot be stored in the profile (%s): %s\n"), storage->what.c_str(), storage->detail.c_str());
                    return kExitProfile;
                }
                if (std::holds_alternative<device::AccountLost>(event)) {
                    std::fprintf(stderr, "%s", T("the relay does not know this device in the account (it was revoked or the account was created again)\n"));
                }
                if (const auto* changed = std::get_if<device::ConnectionChanged>(&event)) {
                    if (changed->link == connection::ControlConnection::LinkPhase::Stopped) {
                        std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"), control::closeReasonName(changed->close_reason));
                        return kExitConnection;
                    }
                }
            }
        }
    }

    // Najde zarizeni uctu podle jmena nebo zacatku device_id.
    std::optional<device::DeviceRecord> findDevice(const std::string& text) {
        const std::vector<device::DeviceRecord> devices = device->devices();
        std::vector<device::DeviceRecord> matches;
        for (const device::DeviceRecord& record : devices) {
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
        if (device->status().registration == profile::RegistrationState::Registered) return kExitOk;
        std::fprintf(stderr, "%s", T("error: this device has no account (apssh register or apssh device-add)\n"));
        return kExitFailed;
    }

    int status();
    int registerAccount();
    int deviceAdd();
    int approve();
    int devices();
    int changeList(bool revoke);
    int connectTo();
    int listen();
    int exec();
    int shell();
    int route();
    int punch();
#if defined(ITHACA_APSSH_WITH_SSH)
    // Spojeni SSH s cilem pro exec a shell; chybu vypise a vrati nullptr.
    std::unique_ptr<access::RemoteConnection> openRemote(const device::DeviceRecord& target);
#endif
    int gui();
    int chatCommand();
    int chatHistory();
    // Chat nad zarizenim: chybu vypise a vrati nullptr.
    std::unique_ptr<chat::ChatService> openChat();
    // <cil> -> id konverzace; chybu vypise.
    std::optional<chat::ConversationId> conversationOf(const std::string& target);
    int chatDelete();
    int chatInteractive(const chat::ConversationId& id, const std::string& target);
    int chatSend(const chat::ConversationId& id);
    int resetAccount();
    int forgetServiceKey();
};

void printDevices(const std::vector<device::DeviceRecord>& devices) {
    for (const device::DeviceRecord& record : devices) {
        const char* state = !record.status_known && !record.this_device ? "?" : (record.online ? "online" : "offline");
        std::printf("  %-32s %-8s %s  %s%s\n", record.name.c_str(), identity::deviceClassName(record.device_class),
                    hexOf(record.device_id).substr(0, 12).c_str(), state, record.this_device ? T("  (this device)") : "");
    }
}

int Program::status() {
    const device::DeviceStatus before = device->status();
    std::printf(T("profile:       %s\n"), before.directory.c_str());
    std::printf(T("version:       %s\n"), before.version.c_str());
    std::printf(T("device:        %s (%s, %s)\n"), before.settings.name.c_str(), identity::deviceClassName(before.settings.device_class),
                control::deviceRoleName(before.settings.role));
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
    std::printf(T("account:       %s"), profile::registrationStateName(before.registration));
    if (!before.user_id.empty()) std::printf(T(" (%s, list version %u, devices %zu)"), before.user_id.c_str(), before.device_list_version, before.device_count);
    std::printf("\n");
    if (before.safety_code.has_value()) {
        std::printf("%s", T("account fingerprint:\n"));
        printCode(*before.safety_code);
    }
    if (before.settings.relay.empty()) return kExitOk;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    const device::DeviceStatus after = device->status();
    std::printf(T("connection:    %s, the relay %s\n"), linkText(after.link),
                after.registration == profile::RegistrationState::Registered ? T("knows this device as a member of the account")
                                                                              : T("does not know this device (unregistered)"));
    if (after.pending != device::PendingOperation::None) std::printf(T("in progress:   %s\n"), device::pendingOperationName(after.pending));
    return kExitOk;
}

// Zepta se na kod z telefonu; nullopt = vstup skoncil.
std::optional<std::string> askCode() { return readLine(T("Code from the phone (6 digits): ")); }

int Program::registerAccount() {
    if (arguments.positional.size() != 1) return usage("register <e-mail>");
    if (device->status().registration == profile::RegistrationState::Registered) {
        std::fprintf(stderr, "%s", T("error: this device already has an account (apssh status)\n"));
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
    if (pending == device::PendingOperation::RegistrationWaitingEmail) {
        std::printf("%s", T("Registration is already running: confirm the link in the e-mail.\n"));
    } else if (pending == device::PendingOperation::RegistrationWaitingCode) {
        std::printf("%s", T("Registration is already running: the e-mail is confirmed.\n"));
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else {
        const Status started = device->registerAccount(arguments.positional[0]);
        if (!started.ok()) return report(T("registration"), started, kExitFailed);
    }
    return pump(-1, [&](const device::Event& event) -> std::optional<int> {
        if (const auto* started = std::get_if<device::RegistrationStarted>(&event)) {
            std::printf(T("An e-mail with a link was sent to the address. Registration code: %s\n"
                          "The page from the e-mail must show the same code. Waiting for the e-mail to be confirmed...\n"),
                        started->registration_code.c_str());
        } else if (std::holds_alternative<device::RegistrationEmailConfirmed>(event)) {
            std::printf("%s", T("The e-mail is confirmed. Add the account to the authenticator app in your phone (QR code on the page).\n"));
            return sendCode();
        } else if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
            if (failed->operation == "register_confirm" && device->status().pending == device::PendingOperation::RegistrationWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* completed = std::get_if<device::RegistrationCompleted>(&event)) {
            std::printf(T("Account created: %s\nAccount fingerprint (compared when another device is added):\n"), completed->user_id.c_str());
            printCode(completed->safety_code);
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
        std::fprintf(stderr, "%s", T("error: this device already has an account (apssh status)\n"));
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
        std::printf("%s", T("Pairing code - must be the same on the approving computer (apssh approve):\n"));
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
        std::printf("%s", T("Adding is already running.\n"));
        if (const std::optional<int> failed = sendCode()) return *failed;
    } else if (current.pending == device::PendingOperation::DeviceAddWaitingPairing && current.pairing_code.has_value()) {
        std::printf("%s", T("Adding is already running.\n"));
        if (const std::optional<int> failed = comparePairingCode(*current.pairing_code)) return *failed;
    } else {
        const Status started = device->requestDeviceAdd(arguments.positional[0]);
        if (!started.ok()) return report(T("adding the device"), started, kExitFailed);
    }
    bool completed = false;
    return pump(-1, [&](const device::Event& event) -> std::optional<int> {
        if (std::holds_alternative<device::DeviceAddStarted>(event)) {
            std::printf("%s", T("The request is at the relay. On a computer of the account run: apssh approve\n"));
            return sendCode();
        }
        if (const auto* failed = std::get_if<device::OperationFailed>(&event)) {
            if (failed->operation == "device_add_confirm" && device->status().pending == device::PendingOperation::DeviceAddWaitingCode) {
                std::printf(T("The code did not pass (%s). Try again.\n"), failed->error.c_str());
                return sendCode();
            }
        } else if (const auto* ready = std::get_if<device::PairingCodeReady>(&event)) {
            return comparePairingCode(ready->pairing_code);
        } else if (const auto* done = std::get_if<device::DeviceAddCompleted>(&event)) {
            std::printf(T("This device is in the account %s. Account fingerprint:\n"), done->user_id.c_str());
            printCode(done->safety_code);
            completed = true;   // jeste pockat, az relay prijme hello se seznamem
        } else if (const auto* hello = std::get_if<device::Connected>(&event)) {
            if (completed && hello->registered) return kExitOk;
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
    const int wait_s = arguments.wait_s < 0 ? 600 : arguments.wait_s;
    std::optional<control::Id16> decided;
    bool                         approved = false;
    return pump(wait_s == 0 ? -1 : wait_s * 1000, [&](const device::Event& event) -> std::optional<int> {
        if (const auto* request = std::get_if<device::DeviceAddRequested>(&event)) {
            if (decided.has_value()) return std::nullopt;
            std::printf(T("Device '%s' (%s) from address %s asks to be added to the account.\n"), request->device_name.c_str(),
                        identity::deviceClassName(request->device_class), request->client_address.c_str());
            if (request->replaces_device_id.has_value()) {
                std::printf(T("WARNING: it replaces the device of the same name (%s).\n"), hexOf(*request->replaces_device_id).substr(0, 12).c_str());
            }
            std::printf("%s", T("Pairing code - must be the same on the new device:\n"));
            printCode(request->pairing_code);
            approved = confirm(T("Does the code match and do you want to add the device? [y/N]: "));
            const Status sent = approved ? device->approveDeviceAdd(request->pairing_id) : device->rejectDeviceAdd(request->pairing_id);
            if (!sent.ok()) return report(T("decision on the request"), sent, kExitFailed);
            decided = request->pairing_id;
        } else if (const auto* resolved = std::get_if<device::DeviceAddResolved>(&event)) {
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
        const std::vector<device::DeviceRecord> list = device->devices();
        bool complete = true;
        for (const device::DeviceRecord& record : list) complete = complete && (record.status_known || record.this_device);
        if (complete || Clock::now() >= deadline) break;
        (void)device->waitEvents(200);
    }
    const device::DeviceStatus current = device->status();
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
    const std::optional<device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;
    if (revoke && !arguments.yes) {
        std::printf(T("Device '%s' (%s) will lose access to the account.\n"), target->name.c_str(), hexOf(target->device_id).substr(0, 12).c_str());
        if (!confirm(T("Really revoke? [y/N]: "))) {
            std::fprintf(stderr, "%s", T("Revocation cancelled.\n"));
            return kExitFailed;
        }
    }
    const Status sent = revoke ? device->revoke(target->device_id) : device->rename(target->device_id, arguments.positional[1]);
    if (!sent.ok()) return report(revoke ? T("revocation") : T("renaming"), sent, kExitFailed);
    // Novy seznam je podepsany a ulozeny; relay ho prijme s novym hello.
    return pump(timeoutMs(), [&](const device::Event& event) -> std::optional<int> {
        if (std::holds_alternative<device::Connected>(event)) {
            std::printf(revoke ? T("Device '%s' has been revoked (list version %u).\n") : T("Device '%s' has a new name (list version %u).\n"),
                        target->name.c_str(), device->status().device_list_version);
            return kExitOk;
        }
        return std::nullopt;
    });
}

// Vzor dat pro mereni: bajt i = (i * 31 + 7) % 251.
std::vector<uint8_t> patternBytes(size_t size) {
    std::vector<uint8_t> data(size);
    for (size_t index = 0; index < size; ++index) data[index] = static_cast<uint8_t>((index * 31 + 7) % 251);
    return data;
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
    const std::optional<device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;

    const Clock::time_point started = Clock::now();
    Result<std::unique_ptr<device::Session>> opened = device->connectTo(target->device_id, kApplication, timeoutMs());
    if (!opened.ok()) return report(T("connection to the device"), opened.error(), opened.error().code == ErrorCode::Io ? kExitConnection : kExitFailed);
    device::Session& session = *opened.value();
    const Status open = session.waitOpen(timeoutMs());
    if (!open.ok()) return report(T("verification of the peer"), open, kExitFailed);
    const double setup_s = std::chrono::duration<double>(Clock::now() - started).count();
    std::printf(T("The session with '%s' is open (peer verified, %.2f s).\n"), target->name.c_str(), setup_s);
    std::printf(T("Path of the data: %s.\n"), session.path().c_str());

    if (arguments.echo) {
        for (;;) {
            const std::optional<std::string> line = readLine("> ");
            if (!line.has_value()) break;
            const std::string text = *line + "\n";
            const Status sent = session.send(control::ByteView(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
            if (!sent.ok()) return report(T("sending"), sent, kExitFailed);
            std::string answer;
            while (answer.size() < text.size()) {
                const device::Session::Received received = session.receive(timeoutMs());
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
        return kExitOk;
    }

    // Odesilani bezi ve vlastnim vlakne: protejsek vraci data hned a obe strany maji zpetny tlak.
    const Clock::time_point transfer_started = Clock::now();
    Status sender_status = okStatus();
    std::thread sender([&] {
        for (size_t offset = 0; offset < payload.size() && sender_status.ok(); offset += kSendChunk) {
            const size_t size = payload.size() - offset < kSendChunk ? payload.size() - offset : kSendChunk;
            sender_status = session.send(control::ByteView(payload.data() + offset, size));
        }
    });
    std::vector<uint8_t> returned;
    returned.reserve(payload.size());
    bool lost = false;
    while (returned.size() < payload.size()) {
        const device::Session::Received received = session.receive(timeoutMs());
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

// Obslouzi jednu prichozi relaci: vraci vse, co prijde.
void echoSession(std::unique_ptr<device::Session> session, std::atomic<int>& finished) {
    const Status open = session->waitOpen(30000);
    if (!open.ok()) {
        std::printf(T("The session from '%s' did not open: %s\n"), session->peerName().c_str(), errorText(open).c_str());
        finished.fetch_add(1);
        return;
    }
    std::printf(T("Path of the data: %s.\n"), session->path().c_str());
    uint64_t total = 0;
    for (;;) {
        const device::Session::Received received = session->receive(1000);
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

int Program::listen() {
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const int connected = connect();
    if (connected != kExitOk) return connected;
    std::printf(T("Listening as '%s'. Quit: Ctrl+C.\n"), device->status().settings.name.c_str());
#if defined(ITHACA_APSSH_WITH_SSH)
    // Sluzba vzdaleneho pristupu: bez --allow-exec kazdou relaci "apssh" odmitne (volajici se dozvi proc).
    std::unique_ptr<access::AccessService> service;
    {
        access::AccessService::Options options;
        options.allow_exec = arguments.allow_exec;
        if (arguments.allow_exec) {
            // Vlastni pristupove heslo: zadava se po kazdem startu, drzi se jen v pameti.
            std::optional<crypto::SecretBytes> first =
                readPassword(T("Access password other devices must enter to run commands here (not the system password, at least 6 characters): "));
            const std::optional<crypto::SecretBytes> second = readPassword(T("Repeat the access password: "));
            auto password = std::make_shared<access::AccessPassword>();
            if (!first.has_value() || !second.has_value() || !crypto::constantTimeEqual(first->view(), second->view()) ||
                !password->set(std::move(*first))) {
                std::fprintf(stderr, "%s", T("error: the two passwords differ or are shorter than 6 characters\n"));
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
        std::fprintf(stderr, "%s", T("error: this program is built without SSH (ITHACA_LIB_WITH_APSSH_SSH) - it cannot run remote commands\n"));
        return kExitUsage;
    }
#endif
    std::vector<std::thread> workers;
    std::atomic<int>         finished{0};
    const int                wait_ms = arguments.wait_s <= 0 ? -1 : arguments.wait_s * 1000;
    const Clock::time_point  deadline = Clock::now() + std::chrono::milliseconds(wait_ms < 0 ? 0 : wait_ms);
    int                      result = kExitOk;
    // Cesta k relay pro mapu ostatnich pocitacu (mereni a vymena po peti minutach).
    device::RouteShare routes(*device, {});
    routes.start();
    // Chat obsluhuje relace "chat" vzdy (i vypnuty: odpovi bye disabled, takze volajici neceka).
    std::unique_ptr<chat::ChatService> chat_service = openChat();
    if (chat_service != nullptr) chat_service->start();
    for (;;) {
        if (chat_service != nullptr) printChatProblems(chat_service->waitEvents(0));   // zpravy listen nevypisuje
        if (arguments.once && finished.load() > 0) break;
        if (wait_ms >= 0 && Clock::now() >= deadline) {
            if (arguments.once) {
                std::fprintf(stderr, "%s", T("error: no session came\n"));
                result = kExitTimeout;
            }
            break;
        }
        bool stopped = false;
        for (const device::Event& event : device->waitEvents(200)) {
            if (chat_service != nullptr && chat_service->handleDeviceEvent(event)) continue;
            if (const auto* incoming = std::get_if<device::IncomingSession>(&event)) {
                if (incoming->application != device::kRouteApplication)
                    std::printf(T("Incoming session from '%s' (%s).\n"), incoming->from_device_name.c_str(), incoming->application.c_str());
                if (incoming->application == device::kRouteApplication) {
                    routes.serve(incoming->session_id);
                    continue;
                }
                if (incoming->application == device::kPunchApplication) {
                    routes.serve(incoming->session_id, [this](device::Session& session, const std::function<bool()>& stopping) { device::answerPunch(*device, session, stopping); });
                    continue;
                }
                if (incoming->application == kRemoteApplication) {
                    // Vzdaleny pristup neni echo: obslouzi ho sluzba (bez --allow-exec ho odmitne).
#if defined(ITHACA_APSSH_WITH_SSH)
                    if (service != nullptr) {
                        Result<std::unique_ptr<device::Session>> remote = device->acceptIncoming(incoming->session_id);
                        const Status served = remote.ok() ? service->serve(remote.take()) : Status(remote.error());
                        if (!served.ok()) std::fprintf(stderr, T("error: the remote access session cannot be served: %s\n"), errorText(served).c_str());
                        if (served.ok() && !arguments.allow_exec) std::printf("%s", T("Remote command refused (listen runs without --allow-exec).\n"));
                        continue;
                    }
#endif
                    (void)device->rejectIncoming(incoming->session_id);
                    std::printf("%s", T("Remote access session refused.\n"));
                    continue;
                }
                Result<std::unique_ptr<device::Session>> accepted = device->acceptIncoming(incoming->session_id);
                if (!accepted.ok()) {
                    std::fprintf(stderr, T("error: the session cannot be accepted: %s\n"), errorText(accepted.error()).c_str());
                    continue;
                }
                workers.emplace_back(echoSession, accepted.take(), std::ref(finished));
            } else if (const auto* changed = std::get_if<device::ConnectionChanged>(&event)) {
                if (changed->link == connection::ControlConnection::LinkPhase::Stopped) {
                    std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"), control::closeReasonName(changed->close_reason));
                    stopped = true;
                } else if (!changed->connected && !changed->detail.empty()) {
                    std::printf(T("Connection to the relay: %s (%s)\n"), linkText(changed->link), changed->detail.c_str());
                }
            } else if (std::holds_alternative<device::AccountLost>(event)) {
                std::fprintf(stderr, "%s", T("the relay does not know this device in the account (it was revoked or the account was created again)\n"));
            }
        }
        if (stopped) {
            result = kExitConnection;
            break;
        }
    }
    for (std::thread& worker : workers) worker.join();
    if (chat_service != nullptr) chat_service->close();
#if defined(ITHACA_APSSH_WITH_SSH)
    if (service != nullptr) service->shutdown();
#endif
    return result;
}

#if defined(ITHACA_APSSH_WITH_SSH)
std::unique_ptr<access::RemoteConnection> Program::openRemote(const device::DeviceRecord& record) {
    const device::DeviceRecord* target = &record;
    access::ConnectOptions options;
    options.timeout_ms = timeoutMs();
    const std::string target_name = target->name;
    options.password = [&target_name](const ssh::PasswordRequest& request) -> std::optional<crypto::SecretBytes> {
        if (request.attempt > 1) std::fprintf(stderr, "%s", T("The password does not match.\n"));
        // Vyzvu sestavuje cil (jmeno uctu); zarizeni doplnujeme my.
        return readPassword("[" + target_name + "] " + request.prompt);
    };
    Result<std::unique_ptr<access::RemoteConnection>> connection = access::RemoteConnection::open(*device, target->device_id, options);
    if (!connection.ok()) {
        const Error& error = connection.error();
        if (error.message == "policy_denied") {
            std::fprintf(stderr, T("error: device '%s' does not allow remote commands (on the target: apssh listen --allow-exec)\n"), target_name.c_str());
        } else if (error.message == "password_required") {
            std::fprintf(stderr, "%s", T("error: the target wants the account password and none was entered\n"));
        } else if (error.message == "bad_password") {
            std::fprintf(stderr, "%s", T("error: the password does not match\n"));
        } else if (error.message == "account_locked") {
            std::fprintf(stderr, "%s", T("error: the operating system of the target says its account is locked\n"));
        } else if (error.message == "password_expired") {
            std::fprintf(stderr, "%s", T("error: the password or the account on the target has expired - change it at the target first\n"));
        } else if (error.message == "account_restricted") {
            std::fprintf(stderr, "%s", T("error: the account on the target may not sign in this way (system policy of the target)\n"));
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
#if !defined(ITHACA_APSSH_WITH_SSH)
    std::fprintf(stderr, "%s", T("error: this program is built without SSH (ITHACA_LIB_WITH_APSSH_SSH) - it cannot run remote commands\n"));
    return kExitExecFailed;
#else
    if (requireAccount() != kExitOk || connect() != kExitOk) return kExitExecFailed;
    const std::optional<device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitExecFailed;

    const std::string target_name = target->name;
#  if defined(_WIN32)
    // Vystup prikazu jsou bajty: zadny prevod koncu radku.
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#  endif
    ssh::ExecRequest request;
    request.command = arguments.remote_command;
    request.on_output = [](std::span<const uint8_t> data, bool is_stderr) {
        std::FILE* out = is_stderr ? stderr : stdout;
        std::fwrite(data.data(), 1, data.size(), out);
        std::fflush(out);
    };
    const std::unique_ptr<access::RemoteConnection> connection = openRemote(*target);
    if (connection == nullptr) return kExitExecFailed;
    Result<ssh::ExecResult> result = connection->ssh().exec(request);
    if (result.ok() && arguments.end_access) {
        const Status ended = connection->ssh().endAccess();
        if (!ended.ok()) std::fprintf(stderr, T("error: the access grant on the target could not be ended: %s\n"), errorText(ended).c_str());
    }
    connection->close();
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
#if !defined(ITHACA_APSSH_WITH_SSH)
    std::fprintf(stderr, "%s", T("error: this program is built without SSH (ITHACA_LIB_WITH_APSSH_SSH) - it cannot run remote commands\n"));
    return kExitExecFailed;
#else
    // Vstup z roury: heslo se cte po radcich a zbytek patri terminalu, proto bez vyrovnavaci pameti.
    g_password_byte_by_byte = true;
    if (requireAccount() != kExitOk || connect() != kExitOk) return kExitExecFailed;
    const std::optional<device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitExecFailed;
    const std::unique_ptr<access::RemoteConnection> connection = openRemote(*target);
    if (connection == nullptr) return kExitExecFailed;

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
    }   // tady se terminal vraci do puvodniho nastaveni
    connection->close();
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
    const std::optional<device::DeviceRecord> target = findDevice(arguments.positional[0]);
    if (!target.has_value()) return kExitFailed;
    std::fprintf(stderr, T("testing the direct path to %s, this takes about 15 s ...\n"), target->name.c_str());
    const device::PunchReport report = device::punchDevice(*device, target->device_id);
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
    if (arguments.positional.size() > 1) return usage(T("route [host]"));
    if (!arguments.positional.empty()) return printRoute(arguments.positional[0]);
    const Result<apssh::transport::RelayAddress> relay = apssh::transport::RelayAddress::parse(device->status().settings.relay);
    if (!relay.ok()) {
        std::fprintf(stderr, "%s", T("error: the relay is not set (apssh --relay <name> ...) - give a host: apssh route <host>\n"));
        return kExitFailed;
    }
    return printRoute(relay.value().host);
}

// Webove rozhrani: sluzba nad zarizenim, server na 127.0.0.1, odkaz s tokenem, prohlizec; konec Ctrl+C.
int Program::gui() {
    if (!arguments.positional.empty()) return usage("gui [--port N] [--no-browser] [--no-connect]");
    local_ui::LocalService::Options service_options;
    // Jen pro testy: hesla prikazu z mych zarizeni overuje testovaci overovac knihovny (prijme presne
    // tuto hodnotu), ne operacni system. Hodnota se nikam nevypisuje a z prostredi procesu se smaze
    // (prikazy cile ji nezdedi).
    const std::string test_password = environmentValue("APSSH_TEST_ACCESS_PASSWORD");
    const bool service_options_test = std::getenv("APSSH_TEST_ACCESS_PASSWORD") != nullptr;   // NOLINT(concurrency-mt-unsafe)
    if (service_options_test) {
        service_options.access_test_password = test_password;
#if defined(_WIN32)
        (void)_putenv_s("APSSH_TEST_ACCESS_PASSWORD", "");
        SetEnvironmentVariableW(L"APSSH_TEST_ACCESS_PASSWORD", nullptr);
#else
        (void)unsetenv("APSSH_TEST_ACCESS_PASSWORD");
#endif
        std::fprintf(stderr, "%s",
                     T("WARNING: APSSH_TEST_ACCESS_PASSWORD - passwords of commands from my devices are verified by a TEST verifier, not the system (tests only)\n"));
    }
    Result<std::unique_ptr<local_ui::LocalService>> service = local_ui::LocalService::open(*device, std::move(service_options));
    if (!service.ok()) return report(T("the interface service"), service.error(), kExitUsage);
    local_ui::LocalUi::Options ui_options;
    ui_options.port = static_cast<uint16_t>(arguments.port);
    // Pristupove heslo: zada se v terminalu po kazdem startu a chce ho stranka i ostatni zarizeni.
    if (!service_options_test && local_ui::LocalService::accessAvailable()) {
        std::optional<crypto::SecretBytes> first = readPassword(
            T("Access password for this computer (the web page and your other devices will ask for it; not the system password, at least 6 characters): "));
        const std::optional<crypto::SecretBytes> second = readPassword(T("Repeat the access password: "));
        if (!first.has_value() || !second.has_value() || !crypto::constantTimeEqual(first->view(), second->view()) ||
            !service.value()->setAccessPassword(std::string_view(reinterpret_cast<const char*>(first->data()), first->size()))) {
            std::fprintf(stderr, "%s", T("error: the two passwords differ or are shorter than 6 characters\n"));
            return kExitUsage;
        }
        local_ui::LocalService* const checked = service.value().get();
        ui_options.password_check = [checked](std::string_view password) { return checked->accessPasswordMatches(password); };
    }
    Result<std::unique_ptr<local_ui::LocalUi>> ui = local_ui::LocalUi::start(*service.value(), ui_options);
    if (!ui.ok()) return report(T("the interface cannot start"), ui.error(), kExitUsage);

    g_interrupted.store(false);
    std::signal(SIGINT, onInterrupt);
    std::signal(SIGTERM, onInterrupt);
#if defined(SIGBREAK)
    std::signal(SIGBREAK, onInterrupt);
#endif
    askProxyPassword();
    service.value()->start(!arguments.no_connect);
    const std::string url = ui.value()->url();
    std::printf(T("apssh: profile %s\n"), device->status().directory.c_str());
    std::printf(T("apssh: interface running at %s\n"), url.c_str());
    std::printf("%s", T("apssh: the link carries the session token - do not share it. Quit: Ctrl+C.\n"));
    if (!arguments.no_browser && !openBrowser(url)) std::fprintf(stderr, "%s", T("warning: the browser could not be opened - open the link yourself\n"));
    while (!g_interrupted.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    ui.value()->stop();
    service.value()->close();
    std::printf("%s", T("apssh: end\n"));
    return kExitOk;
}

// ---- chat, chat-history ------------------------------------------------------------------------------

std::unique_ptr<chat::ChatService> Program::openChat() {
    Result<std::unique_ptr<chat::ChatService>> opened = chat::ChatService::open(*device, chat::ChatService::Options{});
    if (!opened.ok()) {
        std::fprintf(stderr, T("error: the chat store cannot be opened: %s\n"), errorText(opened.error()).c_str());
        return nullptr;
    }
    std::unique_ptr<chat::ChatService> service = opened.take();
    printChatProblems(service->waitEvents(0));
    return service;
}

std::optional<chat::ConversationId> Program::conversationOf(const std::string& target) {
    const device::DeviceStatus status = device->status();
    if (target == "notes") {
        const Result<chat::ConversationId> id = chat::selfConversationId(status.user_id);
        if (id.ok()) return id.value();
        std::fprintf(stderr, T("error: unknown conversation '%s'\n"), target.c_str());
        return std::nullopt;
    }
    if (target.size() == 32 && std::all_of(target.begin(), target.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); })) {
        // id konverzace (32 hex), napr. konverzace s jiz odvolanym zarizenim z vypisu `apssh chat`
        chat::ConversationId id{};
        for (size_t i = 0; i < id.size(); ++i) id[i] = static_cast<uint8_t>(std::stoi(target.substr(i * 2, 2), nullptr, 16));
        return id;
    }
    const std::optional<device::DeviceRecord> record = findDevice(target);
    if (!record.has_value()) return std::nullopt;
    const Result<chat::ConversationId> id = record->this_device ? Result<chat::ConversationId>(makeError(ErrorCode::InvalidArgument, "this device"))
                                                                : chat::deviceConversationId(status.device_id, record->device_id);
    if (id.ok()) return id.value();
    std::fprintf(stderr, T("error: unknown conversation '%s'\n"), target.c_str());
    return std::nullopt;
}

namespace {

// Jmeno autora zpravy: "ja", jmeno ze seznamu, jinak zacatek device_id.
std::string authorOf(device::Device& device, const chat::DeviceId& origin) {
    if (origin == device.status().device_id) return T("me");
    for (const device::DeviceRecord& record : device.devices()) {
        if (record.device_id == origin) return safeText(record.name, " ");
    }
    return hexOf(origin).substr(0, 12);
}

void printMessage(device::Device& device, const chat::StoredMessage& message) {
    std::printf("[%s] %s: %s\n", clockOf(message.sent_at_ms).c_str(), authorOf(device, message.origin_device_id).c_str(),
                safeText(message.text, "        ").c_str());
}

}  // namespace

int Program::chatCommand() {
    const std::vector<std::string>& positional = arguments.positional;
    if (positional.size() > 1 || (positional.empty() && arguments.have_text)) return usage();
    const bool toggle = positional.size() == 1 && !arguments.have_text && (positional[0] == "on" || positional[0] == "off");
    if (positional.empty() || toggle) {
        std::unique_ptr<chat::ChatService> service = openChat();
        if (service == nullptr) return kExitProfile;
        if (toggle) {
            const Status changed = service->setEnabled(positional[0] == "on");
            if (!changed.ok()) {
                std::fprintf(stderr, T("error: the chat store cannot be opened: %s\n"), errorText(changed).c_str());
                return kExitProfile;
            }
        }
        const chat::ChatSettings settings = service->settings();
        std::printf("%s", settings.enabled ? T("Chat is on.\n") : T("Chat is off.\n"));
        if (toggle) return kExitOk;
        for (const chat::ConversationInfo& info : service->conversations()) {
            const std::string title = info.kind == chat::ConversationKind::Self ? std::string(T("Notes (all my devices)"))
                                      : info.title.empty()                       ? hexOf(info.conversation_id)
                                                                                 : safeText(info.title, " ");
            if (info.archived) std::printf(T("%s – archived\n"), (title + " (" + hexOf(info.conversation_id) + ")").c_str());
            else std::printf(T("%s – unread %llu\n"), title.c_str(), static_cast<unsigned long long>(info.unread));
        }
        return kExitOk;
    }
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const std::optional<chat::ConversationId> id = conversationOf(positional[0]);
    if (!id.has_value()) return kExitFailed;
    return arguments.have_text ? chatSend(*id) : chatInteractive(*id, positional[0]);
}

int Program::chatSend(const chat::ConversationId& id) {
    std::unique_ptr<chat::ChatService> service = openChat();
    if (service == nullptr) return kExitProfile;
    if (!service->settings().enabled) {
        std::fprintf(stderr, "%s", T("Chat is off. Turn it on with: apssh chat on\n"));
        return kExitFailed;
    }
    const Result<chat::StoredMessage> sent = service->send(id, arguments.remote_command);
    if (!sent.ok()) {
        if (sent.error().code == ErrorCode::InvalidArgument) {
            std::fprintf(stderr, "%s", T("error: the message is empty, too long (at most 8192 bytes) or contains control characters\n"));
        } else {
            std::fprintf(stderr, T("error: the chat cannot send: %s\n"), errorText(sent.error()).c_str());
        }
        return kExitFailed;
    }
    service->start();
    const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeoutMs());
    if (connect() == kExitOk) {
        bool stopped = false;
        while (!stopped && Clock::now() < deadline) {
            for (const device::Event& event : device->waitEvents(100)) {
                if (service->handleDeviceEvent(event)) continue;
                const auto* changed = std::get_if<device::ConnectionChanged>(&event);
                stopped = stopped || (changed != nullptr && changed->link == connection::ControlConnection::LinkPhase::Stopped);
            }
            const Result<std::vector<chat::ChatEvent>> events = service->waitEvents(0);
            printChatProblems(events);
            if (!events.ok()) break;
            for (const chat::ChatEvent& event : events.value()) {
                const auto* delivered = std::get_if<chat::MessageDelivered>(&event);
                if (delivered != nullptr && delivered->conversation_id == id && delivered->stream == sent.value().stream &&
                    delivered->through_seq >= sent.value().seq) {
                    service->close();
                    std::printf("%s", T("Delivered.\n"));
                    return kExitOk;
                }
            }
        }
    }
    service->close();
    std::printf("%s", T("Not delivered yet; it will be delivered when the device is online and apssh runs on both.\n"));
    return kExitTimeout;
}

int Program::chatInteractive(const chat::ConversationId& id, const std::string& target) {
    std::unique_ptr<chat::ChatService> service = openChat();
    if (service == nullptr) return kExitProfile;
    if (!service->settings().enabled) {
        std::fprintf(stderr, "%s", T("Chat is off. Turn it on with: apssh chat on\n"));
        return kExitFailed;
    }
    service->start();
    const int connected = connect();
    if (connected != kExitOk) {
        service->close();
        return connected;
    }
    std::printf(T("Chat with '%s'. Type a message and press Enter; end with Ctrl+D (Ctrl+Z on Windows).\n"), target.c_str());
    // Klavesnice ve vedlejsim vlakne (getline blokuje); vlakno se odpoji, konec programu ho ukonci.
    struct Keyboard {
        std::mutex              mutex;
        std::deque<std::string> lines;
        bool                    ended = false;
    };
    auto keyboard = std::make_shared<Keyboard>();
    std::thread([keyboard] {
        std::string line;
        while (std::getline(std::cin, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            const std::lock_guard<std::mutex> lock(keyboard->mutex);
            keyboard->lines.push_back(line);
        }
        const std::lock_guard<std::mutex> lock(keyboard->mutex);
        keyboard->ended = true;
    }).detach();
    int result = kExitOk;
    for (;;) {
        std::deque<std::string> lines;
        bool                    ended = false;
        {
            const std::lock_guard<std::mutex> lock(keyboard->mutex);
            lines.swap(keyboard->lines);
            ended = keyboard->ended;
        }
        for (const std::string& line : lines) {
            if (line.empty()) continue;
            const Result<chat::StoredMessage> sent = service->send(id, line);
            if (sent.ok()) continue;
            if (sent.error().code == ErrorCode::InvalidArgument) {
                std::fprintf(stderr, "%s", T("error: the message is empty, too long (at most 8192 bytes) or contains control characters\n"));
            } else {
                std::fprintf(stderr, T("error: the chat cannot send: %s\n"), errorText(sent.error()).c_str());
            }
        }
        if (ended) break;
        bool stopped = false;
        for (const device::Event& event : device->waitEvents(100)) {
            if (service->handleDeviceEvent(event)) continue;
            if (const auto* changed = std::get_if<device::ConnectionChanged>(&event)) {
                if (changed->link == connection::ControlConnection::LinkPhase::Stopped) {
                    std::fprintf(stderr, T("error: the connection to the relay ended (%s)\n"), control::closeReasonName(changed->close_reason));
                    stopped = true;
                }
            }
        }
        if (stopped) {
            result = kExitConnection;
            break;
        }
        const Result<std::vector<chat::ChatEvent>> events = service->waitEvents(0);
        printChatProblems(events);
        if (!events.ok()) break;
        for (const chat::ChatEvent& event : events.value()) {
            if (const auto* added = std::get_if<chat::MessageAdded>(&event)) {
                if (added->message.conversation_id == id && !added->own) printMessage(*device, added->message);
            } else if (const auto* typing = std::get_if<chat::TypingChanged>(&event)) {
                if (typing->conversation_id == id && typing->active) std::printf(T("(%s is typing)\n"), authorOf(*device, typing->device_id).c_str());
            }
        }
    }
    service->close();
    return result;
}

int Program::chatDelete() {
    if (arguments.positional.size() != 1) return usage();
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const std::optional<chat::ConversationId> id = conversationOf(arguments.positional[0]);
    if (!id.has_value()) return kExitFailed;
    std::unique_ptr<chat::ChatService> service = openChat();
    if (service == nullptr) return kExitProfile;
    if (!arguments.yes) {
        std::printf("%s", T("The local copy of the conversation will be deleted; messages of devices in the account come back from your other devices.\n"));
        if (!confirm(T("Really delete it? [y/N]: "))) return kExitFailed;
    }
    const Status deleted = service->deleteConversation(*id);
    if (!deleted.ok()) return report(T("deleting the conversation"), deleted, deleted.code == ErrorCode::NotFound ? kExitFailed : kExitProfile);
    std::printf("%s", T("The conversation has been deleted.\n"));
    return kExitOk;
}

int Program::chatHistory() {
    if (arguments.positional.size() != 1) return usage();
    const int account = requireAccount();
    if (account != kExitOk) return account;
    const std::optional<chat::ConversationId> id = conversationOf(arguments.positional[0]);
    if (!id.has_value()) return kExitFailed;
    std::unique_ptr<chat::ChatService> service = openChat();
    if (service == nullptr) return kExitProfile;
    if (!service->settings().store_open) {
        std::fprintf(stderr, "%s", T("Chat is off. Turn it on with: apssh chat on\n"));
        return kExitFailed;
    }
    const Result<std::vector<chat::HistoryEntry>> entries = service->history(*id, static_cast<size_t>(arguments.limit), std::nullopt);
    if (!entries.ok()) return report(T("chat history"), entries.error(), kExitFailed);
    for (const chat::HistoryEntry& entry : entries.value()) printMessage(*device, entry.message);
    return kExitOk;
}

int Program::resetAccount() {
    if (device->status().registration == profile::RegistrationState::Unregistered) {
        std::printf("%s", T("The profile has no account.\n"));
        return kExitOk;
    }
    if (!arguments.yes) {
        std::printf("%s", T("The profile will lose the account (user key and device list); the other devices of the account will keep it in their list.\n"));
        if (!confirm(T("Really delete the account from the profile? [y/N]: "))) return kExitFailed;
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

}  // namespace

int main(int argc, char** argv) {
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
    const bool known = command == "status" || command == "register" || command == "device-add" || command == "approve" ||
                       command == "devices" || command == "rename" || command == "revoke" || command == "connect" ||
                       command == "listen" || command == "exec" || command == "shell" || command == "gui" || command == "reset-account" ||
                       command == "forget-service-key" || command == "route" || command == "punch" || command == "chat" ||
                       command == "chat-history" || command == "chat-delete";
    if (!known) return usage(formatted(T("unknown command: %s"), command));
    // `route <pocitac>` nepotrebuje profil, takze jde pustit i vedle bezici `apssh gui`.
    if (command == "route" && program.arguments.positional.size() == 1) return printRoute(program.arguments.positional[0]);
    const int opened = program.open();
    if (opened != kExitOk) return opened;

    int result = kExitUsage;
    if (command == "status") result = program.status();
    else if (command == "register") result = program.registerAccount();
    else if (command == "device-add") result = program.deviceAdd();
    else if (command == "approve") result = program.approve();
    else if (command == "devices") result = program.devices();
    else if (command == "rename") result = program.changeList(false);
    else if (command == "revoke") result = program.changeList(true);
    else if (command == "connect") result = program.connectTo();
    else if (command == "listen") result = program.listen();
    else if (command == "exec") result = program.exec();
    else if (command == "shell") result = program.shell();
    else if (command == "route") result = program.route();
    else if (command == "punch") result = program.punch();
    else if (command == "gui") result = program.gui();
    else if (command == "chat") result = program.chatCommand();
    else if (command == "chat-history") result = program.chatHistory();
    else if (command == "chat-delete") result = program.chatDelete();
    else if (command == "reset-account") result = program.resetAccount();
    else if (command == "forget-service-key") result = program.forgetServiceKey();
    program.device.reset();   // radne bye a zapis logu pred koncem
    return result;
}
