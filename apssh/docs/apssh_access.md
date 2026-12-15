# `ithaca::apssh_access` – vzdálený přístup nad fasádou zařízení (komponenta `apssh_access`)

Cíl CMake `ithaca::apssh_access` (statická knihovna). Staví se jen s volbami
`ITHACA_LIB_WITH_APSSH=ON` **a** `ITHACA_LIB_WITH_APSSH_SSH=ON`. Vrstva L6 (fasáda) protokolu apssh
([apssh/design.md](../apssh/design.md), A7).

## Přístupové heslo apssh

`access::AccessPassword` je ověřovač pro `AccessService::Options::verifier`: heslo (aspoň 6 znaků) zvolené majitelem
cíle po startu programu, drží se jen v paměti a není to heslo ani PIN systému. Používá ho `apssh gui` (dialog po
spuštění) a `apssh listen --allow-exec` (dotaz v terminálu); knihovna sama má dál výchozí ověřovač systému.

## Účel

Spojit fasádu zařízení ([`apssh_device`](apssh_device.md): profil, účet, relace mezi zařízeními)
s SSH nad proudem ([`apssh_ssh`](apssh_ssh.md)) do dvou věcí, které aplikace potřebuje:

- **cíl** – `AccessService`: přijímá relace aplikace `apssh`, každou obslouží ve vlastním vlákně,
  klíč hostitele a počítadla špatných hesel drží v profilu, povolení v paměti;
- **volající** – `RemoteConnection` a funkce `exec()` / `endAccess()`: relace k cílovému zařízení
  účtu + SSH nad ní.

Nad komponentou stojí C API 1.4.0 ([`apssh_c`](apssh_c.md)), balíček Pythonu
([`apssh_python`](apssh_python.md)) a příkazy `exec` a `listen --allow-exec` programu `apssh`.

**Výchozí stav je zakázáno**: bez `allow_exec` cíl každou relaci vzdáleného přístupu odmítne.

## Závislosti

- Komponenty `apssh_device`, `apssh_ssh`, `osauth`, `io` (soukromé soubory profilu), `apssh_events`.
- Připojení: `target_link_libraries(muj-cil PRIVATE ithaca::apssh_access)`.

## Vlákna a real-time

- `AccessService` má **jedno vlákno na příchozí relaci** (nejvýš `max_connections`, výchozí 16);
  metody smí volat libovolné vlákno. `shutdown()` (i destruktor) zavře relace a počká na vlákna.
- `RemoteConnection` obsluhuje jedno vlákno; `exec()` blokuje do konce příkazu.
- **Nic není `RT-SAFE`.**

## Hlavičky

| Hlavička | Obsah |
|---|---|
| `ithaca/apssh/access/remote_access.h` | `AccessService`, `RemoteConnection`, `ConnectOptions`, `ExecOutcome`, `exec()`, `endAccess()`, `kApplication` |

## Klíčové typy

| Typ | Co dělá |
|---|---|
| `AccessService::open(device, options)` | načte nebo vytvoří klíč hostitele, načte stav pokusů; ověřovač a spouštěč jsou výchozí systémové (`osauth::systemPasswordVerifier`, `ssh::shellCommandRunner`) |
| `AccessService::Options` | `allow_exec` (**`false`**), `verifier`, `runner`, `limits` (3 pokusy, 15 min), `failure_delay_ms`, `max_connections` |
| `AccessService::serve(session)` | převezme relaci z `Device::acceptIncoming` (aplikace `apssh`) a obslouží ji; po konci spojení relaci hned uvolní (zmizí z `Device::sessions()`) |
| `AccessService::setAllowExec(allow)` | zapne / vypne spouštění; **vypnutí odvolá všechna povolení a zavře běžící relace** (po novém zapnutí chce cíl znovu heslo) |
| `AccessService::info()` | účet, otisk klíče hostitele, `allow_exec`, jméno ověřovače, zda je dostupný a zda je testovací, počet relací |
| `AccessService::grants() / revoke(device) / revokeAll()` | povolení; odvolání zavře i běžící relace zařízení a zapíše `access_ended` (`local_revoke`) |
| `RemoteConnection::open(device, target, options)` | `Device::connectTo(target, "apssh")`, ověření protějšku, SSH a přihlášení; `ssh()` dává `ssh::ClientConnection` |
| `exec(device, target, request, options)` | jeden příkaz: spojení, přihlášení, příkaz, konec; vrací `ExecOutcome` (`result`, `used_password`, `host_key_fingerprint`) |
| `endAccess(device, target)` | zruší na cíli povolení tohoto zařízení; bez povolení nic nedělá |

### Soubory v profilu cíle

| Soubor | Obsah | Práva |
|---|---|---|
| `apssh.ssh_host_key` | soukromý klíč hostitele SSH (Ed25519, text OpenSSH); vznikne při prvním otevření služby | jen účet vlastníka (`io::writePrivateFile`) |
| `apssh.ssh_attempts.json` | počítadla špatných hesel a blokace (`AccessControl::exportState`) | jen účet vlastníka |

Povolení se **neukládá** – po restartu služby chce cíl heslo znovu. Blokace restart přežije.
Klíč hostitele není tajemství, na kterém stojí důvěra mezi zařízeními (tu nese apssh obal); jeho
ztráta znamená jen nový klíč.

## Chyby

Chyby `Device::connectTo` a `Session::waitOpen` (cíl není online, není v seznamu zařízení) a chyby
[`apssh_ssh`](apssh_ssh.md#chyby) s texty `policy_denied`, `password_required`, `bad_password`,
`blocked:<s>`, `verifier_unavailable`, `host_key_mismatch`, `account_locked`, `password_expired`,
`account_restricted`. Navíc:

| Kód | Kdy |
|---|---|
| `InvalidArgument` | `serve()`: relace není aplikace `apssh` |
| `Busy` | `serve()`: příliš mnoho relací, nebo služba končí |
| `Format` | `open()`: klíč hostitele v profilu je poškozený |
| `Io` | `open()`: soubory profilu nejdou číst nebo zapsat |

## Příklad

```cpp
#include <ithaca/apssh/access/remote_access.h>

using namespace ithaca::apssh;

// Cíl:
auto service = access::AccessService::open(*device, {.allow_exec = true});
for (const device::Event& event : device->waitEvents(200)) {
    if (const auto* incoming = std::get_if<device::IncomingSession>(&event)) {
        if (incoming->application == access::kApplication) {
            service.value()->serve(device->acceptIncoming(incoming->session_id).take());
        }
    }
}

// Volající:
access::ConnectOptions options;
options.password = [](const ssh::PasswordRequest& request) { return askUser(request.prompt); };
auto done = access::exec(*device, target_id, {.command = "hostname"}, options);
if (done.ok()) use(done.value().result.exit_status, done.value().result.output);
```

## Testy

Komponenta potřebuje dvě zařízení účtu a relay, proto ji zkouší testy Pythonu nad C API
(`python/tests/apssh_api/test_access.py`, součást `test_apssh_python`) proti malému relay na
`127.0.0.1`: heslo jen poprvé a pak povolení, špatná hesla, blokace, která přežije restart služby,
výchozí zákaz, zrušení a odvolání povolení, obsah logu obou stran (žádné heslo ani příkaz), program
`apssh exec` proti cíli s testovacím ověřovačem a `apssh listen` bez / s `--allow-exec`.
Heslo ověřuje **pojmenovaný testovací ověřovač**; proti ověřovači operačního systému se v testech
žádné heslo neposílá.

## Hooky

Žádné.

## Co zatím chybí

- Potvrzení příchozí relace uživatelem na cíli a zobrazení aktivních povolení v UI.
- Odvolání povolení na cíli příkazem programu (dnes končí s `apssh listen`, nebo `exec --end-access`).
- Shell, přenos souborů.
