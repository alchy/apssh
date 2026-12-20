# `ithaca::apssh_ssh` – SSH nad relací mezi zařízeními (komponenta `apssh_ssh`)

Cíl CMake `ithaca::apssh_ssh` (statická knihovna v `apssh/CMakeLists.txt`). Staví se jen s volbou
`APSSH_WITH_SSH=ON` (výchozí zapnuto). Vrstva L3 protokolu apssh
([ap/design.md](../../deps/ithaca-lib/docs/ap/design.md), A5); bajty na drátě popisuje
[apssh-ssh.md](apssh-ssh.md).

## Účel

Server a klient SSH, které místo soketu mluví přes **libovolný proud bajtů** (port `ByteStream`) –
v apssh přes relaci mezi dvěma zařízeními účtu. První krok k milníku M1a: `exec` na vzdáleném
zařízení s heslem účtu operačního systému.

- **Klíč hostitele bez „důvěřuj při prvním použití“**: cíl pošle klíč úvodní výměnou uvnitř ověřené
  relace, klient v SSH přijme jen přesně tento klíč. Soubory `known_hosts` ani konfigurace `ssh` se
  nečtou.
- **Heslo jen poprvé, pak povolení**: `keyboard-interactive` heslem účtu, pod kterým cíl běží
  (ověřuje port [`osauth`](osauth.md)); po úspěchu má volající *zařízení* povolení v paměti cíle.
- **Limity**: tři špatná hesla = 15 minut blokace dvojice zařízení × účet, zdržení odpovědi po
  špatném hesle; stav pokusů jde uložit a načíst.
- **`exec`**: příkaz vykoná shell účtu (port `CommandRunner`, adaptér nad [`process`](../../deps/ithaca-lib/docs/api/process.md));
  stdout a stderr odděleně jako bajty, vstup, návratový kód.
- Rozhraní počítá s dalšími kroky (shell s terminálem, sftp): klient i server jsou stavěné kolem
  kanálů SSH, dnes server ostatní žádosti odmítá.

SSH dělá knihovna **libssh** (LGPL-2.1) – viz [third_party.md](third_party.md). Linkuje se
**dynamicky (`SHARED`, LGPL-2.1 §6b)** jako samostatná knihovna `libssh.dylib` / `libssh.so` /
`ssh.dll`; žádná veřejná hlavička komponenty ji nevkládá.

## Závislosti

- Komponenty `core`, `log`, `crypto` (`SecretBytes`), `net` (pár soketů pro most), `process`,
  `osauth`, `ap_secure` (`DeviceId`), `ap_events`, `ap_codec`.
- Cizí: libssh 0.12.2 (statická knihovna nad stejnou kopií Mbed TLS, jakou používá `crypto`).
  Kdo program s ní šíří, přikládá text licence a odkaz na zdroje – viz
  [third_party.md](third_party.md#libssh).
- Připojení: `target_link_libraries(muj-cil PRIVATE ithaca::apssh_ssh)`.

## Vlákna a real-time

- `serveConnection()` a `ClientConnection` obsluhuje **vlákno volajícího** (blokují). Ukončit je
  z jiného vlákna jde zavřením proudu (`ByteStream::close`, `ClientConnection::close`).
- libssh čte ze soketu, ne z našeho proudu. Každé spojení má proto **most**: pár spojených soketů
  (`net::TcpSocket::pair`, žádný port neposlouchá) a **dvě vlákna**, která přelévají proud → soket
  a soket → proud. Je to výjimka z pravidla „vlákna jen v L1 a L6“ (design A1, pravidlo 3).
- `AccessControl` je bezpečná pro více vláken (vnitřní zámek). **Nic není `RT-SAFE`.**
- Testy nezávisejí na plánování vláken: každý krok čeká na odpověď protějšku, čas dodávají hodiny testu.

## Hlavičky

| Hlavička | Obsah |
|---|---|
| `ithaca/apssh/ssh/byte_stream.h` | port `ByteStream` (`send`, `receive(timeout)`, `close`), `memoryStreamPair()` pro testy |
| `ithaca/apssh/ssh/host_key.h` | `HostKey` – klíč hostitele Ed25519: vznik, text k uložení, veřejný řádek, otisk |
| `ithaca/apssh/ssh/access_control.h` | `AccessControl` – povolení v paměti, počítání pokusů, blokace, uložení stavu |
| `ithaca/apssh/ssh/command_runner.h` | port `CommandRunner` / `RunningCommand`, `shellCommandRunner()`, `shellCommandLine()` |
| `ithaca/apssh/ssh/ssh_server.h` | `serveConnection(stream, ServerConfig)`, `ServerReport`, `kAccessEndSubsystem` |
| `ithaca/apssh/ssh/ssh_client.h` | `ClientConnection` (`open`, `exec`, `endAccess`, `close`), `ExecRequest`, `ExecResult`, `PasswordProvider` |

## Klíčové typy

| Typ | Co dělá |
|---|---|
| `ByteStream` | spolehlivý proud bajtů v pořadí; `send` z jednoho vlákna, `receive` z jiného, `close` odkudkoli |
| `HostKey::generate()` / `fromPrivateText()` | nový klíč / klíč z uloženého textu (formát OpenSSH, drží se v `SecretBytes`) |
| `AccessControl::hasGrant / grant / revoke / revokeAll / grants` | povolení volajících zařízení – **jen v paměti** |
| `AccessControl::recordFailure / recordSuccess / blockedUntil / attemptsLeft` | pokusy dvojice zařízení × účet (`max_failures` = 3) i globální limit na celý účet napříč všemi zařízeními (`max_account_failures` = 5), aby více zařízení nezamklo účet OS; čas se předává (žádné hodiny uvnitř) |
| `AccessControl::beginVerification / endVerification` | ověření hesla účtu jedno po druhém: čeká (nejdéle `wait_ms`), dokud běží jiné ověření téhož účtu (i z jiného zařízení), pak zkontroluje blokaci dvojice i globální blokaci účtu; po `started` = `true` volat `endVerification`. Server SSH je volá kolem `PasswordVerifier::verify` a započtení výsledku, takže souběžná spojení limit pokusů neobejdou |
| `AccessControl::exportState / importState / setChangeHandler` | stav pokusů jako JSON (`{"version":2,"entries":[…],"accounts":[…]}`), aby blokace (per zařízení i globální per účet) přežila restart; bajty jména účtu, které nejsou platné UTF-8, se ve vývozu nahradí (U+FFFD) |
| `ServerConfig` | klíč hostitele, `AccessControl`, `PasswordVerifier`, `allow_exec` (**výchozí `false`**), `CommandRunner`, volající zařízení a id relace do logu, účet, meze, hodiny |
| `serveConnection()` | obslouží jedno spojení: úvodní výměna → SSH → přihlášení → kanály; vrací `ServerReport` |
| `ClientConfig::password` | zpětné volání, které knihovna zavolá, **jen když cíl heslo chce**; vrací `SecretBytes` nebo `nullopt` (zrušeno) |
| `ClientConnection::exec(ExecRequest)` | příkaz, vstup, mez času; výstup do `ExecResult` nebo po částech do `on_output`. Výstup sbíraný do `ExecResult` má mez `max_output_bytes` (stdout a stderr dohromady, výchozí `kDefaultMaxOutputBytes` = 16 MiB, `0` = bez meze): zbytek se zahodí a `output_truncated` je `true` |
| `ClientConnection::endAccess()` | požádá cíl o zrušení povolení (`access-end@apssh`) |
| `shellCommandRunner()` | Windows: `pwsh`, jinak `powershell.exe`, s `-NoProfile -NonInteractive -Command`, výstup UTF-8; příkaz jde do obalu jako base64 a běží jako vlastní blok skriptu, takže chybové hlášky ukazují jen text příkazu, nikdy obal; Linux a macOS: shell účtu `-c`; pracovní složka = domovská složka; roury, žádný terminál |

### Průběh přihlášení na cíli

1. Bez `allow_exec` cíl odmítne už úvodní výměnu (klient dostane `policy_denied`).
2. Metoda `none`: má-li zařízení povolení, je přihlášeno (`ssh_authenticated`, metoda `grant`).
3. Jinak `keyboard-interactive`: je-li dvojice blokovaná, cíl heslo **neověřuje** a pošle
   `apssh:blocked:<s>`. Jinak jedna výzva, ověření portem `PasswordVerifier` (souběžná spojení téže
   dvojice se ověřují jedno po druhém a čekající vidí blokaci od předchozího):
   - přijato → povolení pro zařízení (`access_granted`), počítadlo se nuluje;
   - odmítnuto → pokus se počítá, odpověď se zdrží o `failure_delay_ms` (1 s), při třetím pokusu
     blokace (`access_blocked`); důvod ověřovače `account_locked`, `password_expired` nebo
     `account_restricted` jde do logu a volajícímu (`apssh:account:<důvod>`) – neplatí, je-li
     zároveň blokace;
   - nedostupné → není to pokus, klient dostane `verifier_unavailable`.
4. Šest neúspěšných žádostí o přihlášení nebo 120 s bez přihlášení spojení ukončí.
5. Přihlášené spojení, na kterém `idle_timeout_ms` (60 s) neběží žádný příkaz – bez kanálu, nebo
   s otevřeným kanálem bez `exec` (odmítnuté žádosti `pty-req`, `shell`, … mez neobnovují) –
   cíl ukončí (`ServerReport::status` = `Timeout`).

Heslo žije v paměti cíle jen po dobu ověření (`SecretBytes`), u klienta jen od zpětného volání po
odeslání. Do logu jde, **že** se ověřovalo a jak to dopadlo – nikdy heslo, příkaz ani výstup.

## Interaktivní shell

`ClientConnection::shell(ShellRequest)` otevře na cíli pseudoterminál a drží ho, dokud shell
neskončí nebo se uživatel neodpojí. Volající dodá tři funkce, všechny se volají z vlákna, které
běží v `shell()`: `read_input` (co uživatel napsal; `false` = odpojit), `current_size` (velikost
okna) a `on_output` (bajty se sekvencemi VT). Na cíli shell spouští `CommandRunner::startTerminal`
(`shellCommandRunner`: PowerShell na Windows, jinde přihlašovací shell účtu). Z příkazové řádky:
`apssh shell <zařízení>`, odpojení `~.` na začátku řádku.

## Chyby

| Kód | Text | Kdy |
|---|---|---|
| `Unsupported` | `policy_denied` | cíl vzdálené příkazy nepovoluje |
| `Unsupported` | `verifier_unavailable` | cíl heslo neumí ověřit |
| `Unsupported` | `version_unsupported` | cíl mluví jinou verzí úvodní výměny |
| `VerificationFailed` | `host_key_mismatch` | SSH se prokázalo jiným klíčem než úvodní výměna |
| `VerificationFailed` | `password_required` | cíl chce heslo a žádné není (nebo uživatel zadání zrušil) |
| `VerificationFailed` | `bad_password` | heslo cíl odmítl |
| `VerificationFailed` | `account_locked` / `password_expired` / `account_restricted` | systém cíle účet odmítl z jiného důvodu než špatné heslo (zamčený účet, vypršelé heslo, omezení přihlášení); pokus se počítá |
| `Busy` | `blocked:<sekund>` | příliš mnoho špatných hesel |
| `Format` | | protějšek nemluví úvodní výměnou |
| `Timeout` | | mez kroku nebo příkazu (`exec` pak spojení zavře a cíl příkaz ukončí) |
| `Io` | | spojení spadlo |
| `Internal` | | libssh nejde inicializovat; popisovač soketu mimo rozsah, který libssh přijme (viz níže) |

## Příklad

Přeložený příklad je `tests/ssh/example_apssh_ssh.cpp` (test `test_apssh_ssh_example`); zkráceně:

```cpp
#include <ithaca/apssh/ssh/ssh_client.h>
#include <ithaca/apssh/ssh/ssh_server.h>

using namespace ithaca::apssh;

// Cíl (vlastní vlákno na spojení):
ssh::ServerConfig server;
server.host_key = &host_key;          // ssh::HostKey z profilu
server.access = &access;              // ssh::AccessControl
server.verifier = verifier.get();     // osauth::systemPasswordVerifier()
server.allow_exec = true;             // výchozí je zakázáno
server.runner = runner.get();         // ssh::shellCommandRunner()
server.account = account.qualifiedName();
ssh::ServerReport report = ssh::serveConnection(stream, server);

// Volající:
ssh::ClientConfig client;
client.password = [](const ssh::PasswordRequest& request) { return askUser(request.prompt); };
auto connection = ssh::ClientConnection::open(stream, client);
if (!connection.ok()) return connection.error();            // policy_denied, bad_password, blocked:900 …
auto result = connection.value()->exec({.command = "hostname"});
// result.value().exit_status, .output, .error_output
```

## Log

Události SSH a vzdáleného přístupu patří aplikaci, ne protokolu ap – katalog knihovny
(`docs/protocols/ap-log-events.md` v ithaca-lib) je nezná. Popisuje je katalog aplikace
`include/ithaca/apssh/ssh/ssh_events.h` (tabulka `src/ssh/ssh_events.cpp`) nad kodérem knihovny
`ap::events::EventSpec`: stejná pravidla zprávy `{"event":…}`, typů polí a výčtů, kanál `apssh.session`.

| událost | úroveň | pole |
|---|---|---|
| `ssh_started` | INFO | `session_id`, `role` (`client` · `server`) |
| `ssh_authentication_requested` | INFO | `session_id`, `peer_device_id`, `request` (`none` · `keyboard_interactive`) |
| `ssh_authenticated` | INFO | `session_id`, `peer_device_id`, `method` (`password` · `grant`) |
| `ssh_authentication_failed` | WARNING | `session_id`, `peer_device_id`, `reason`, `attempts_left` |
| `access_granted` | INFO | `peer_device_id` |
| `access_ended` | INFO | `peer_device_id`, `reason` (`caller_request` · `local_revoke` · `account_revoked`) |
| `access_blocked` | WARNING | `peer_device_id`, `blocked_until` |
| `channel_opened` | INFO | `session_id`, `channel`, `channel_type` |
| `exec_started` / `channel_closed` | INFO | `session_id`, `channel` |
| `exec_finished` | INFO | `session_id`, `channel`, `exit_status` |

Příkaz ani jeho výstup se nelogují.

## Testy

`tests/ssh/` – klient i server v jednom procesu nad `memoryStreamPair`, heslo ověřuje
`osauth::TestPasswordVerifier`, příkazy falešný spouštěč (jeden test a příklad skutečný shell):

- `test_apssh_ssh_access_control` – povolení, blokace po třech pokusech, vypršení, uložení a
  načtení stavu, posunuté hodiny, klíč hostitele, pár proudů v paměti;
- `test_apssh_ssh_exec` – heslo jen poprvé a pak povolení; bez hesla; zrušené zadání; tři špatná
  hesla a blokace (heslo se pak neověřuje ani správné); nedostupný ověřovač; výchozí zákaz;
  **podvržený klíč hostitele** (spojení končí dřív, než odejde heslo); cizí protokol a jiná verze;
  vstup příkazu, 3 MiB výstupu přes malý proud (zpětný tlak), mez příkazu; `access-end@apssh`;
  odvolání na cíli; skutečný shell; obsah logu (žádné heslo ani příkaz);
- `test_apssh_ssh_example`.

## Přenositelnost a známá omezení

- Ověřeno překladem a testy na Windows 11 (MSVC). **Linux a macOS: zatím jen čtením kódu** – ručně
  psaná konfigurace libssh (`src/ssh/libssh/config.h`) má větve pro glibc a macOS, které je
  třeba ověřit překladem.
- libssh 0.12 si z volby `SSH_OPTIONS_FD` bere jen **dolních 16 bitů** popisovače soketu. Klient
  proto popisovač nad 65535 odmítne chybou `Internal` (na Windows by to znamenalo proces s více než
  ~16 tisíci otevřenými objekty). Server tímto omezením netrpí.
- libssh soket předaný klientovi volbou při `ssh_disconnect` nezavírá; zavírá ho most (popsáno
  v `src/ssh/bridge.h`).

## Hooky

Žádné – komponenta nemá uživatelské rozhraní ani služby.

## Co zatím chybí

- Shell s terminálem (PTY / ConPTY), sftp, přesměrování portů (další kroky M1).
- Jiný účet než ten, pod kterým cíl běží (chce práva služby).
- Klíč hostitele v úložišti klíčů systému (dnes soukromý soubor v profilu).
