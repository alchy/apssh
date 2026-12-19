# `ithaca::apssh_local_ui` – webové rozhraní `apssh gui` (komponenta `apssh_local_ui`)

Služba `LocalService` nad fasádou zařízení a stránka `apssh gui` (`apssh_page.h`: `apsshPage()`,
`findAsset()`), za obecným místním webovým rozhraním knihovny ithaca-lib (komponenta
`ap_local_web`: `HttpServer`, `UiBackend`, `LocalUi`; popis ochrany a cest v
`deps/ithaca-lib/docs/api/ap_local_ui.md`).

Cíl CMake `ithaca::apssh_local_ui` (statická knihovna v `apssh/CMakeLists.txt`, veřejně připojuje
`ap_local_web`). S `APSSH_WITH_SSH=ON` (výchozí) umí navíc příkazy na jiném zařízení. Vrstva L6
nad fasádou `ap_device` (a volitelně [`apssh_access`](apssh_access.md)).

## Účel

Okno aplikace apssh bez Pythonu a bez souborů vedle programu: příkaz `apssh gui` spustí místní
službu nad profilem, malý server HTTP **jen na 127.0.0.1** a otevře stránku v prohlížeči. Stránka
(`index.html`, `app.css`, `app.js`) je **vložená do programu při překladu**; zdroj pravdy je
`clients/web_local/static/` (zdroje `apssh_page.cpp` a `local_service.cpp` jsou v `clients/web_local/`).

`LocalService` – služba nad `device::Device`: snímek stavu (JSON), akce rozhraní, čerpadlo
událostí, zkouška spojení s ozvěnou, příchozí relace s mezí 30 s, příkaz na jiném zařízení.

## Závislosti

- Komponenty `ap_local_web`, `ap_device`, `net`, `crypto` (náhoda, mazání tajemství),
  `ap_codec` / `ap_identity` / `ap_control` / `ap_secure` (převody do JSON); s SSH
  `apssh_access`, `apssh_ssh`, `osauth`. JSON: vložená `nlohmann/json` (jen uvnitř zdrojů).
- Vložení stránky: `cmake/ApsshLocalUiAssets.cmake` knihovny; generovaný zdroj
  `<sestavení>/local_ui_assets.cpp`.

## Vlákna a real-time

- `LocalService`: vlákno čerpadla událostí, vlákno na zkoušku spojení a na přijatou relaci
  s ozvěnou. Akce `exec` blokuje vlákno svého spojení do konce příkazu (nejvýš 2 minuty).
- Pořadí ukončení: `LocalUi::stop()`, pak `LocalService::close()`, pak zavřít `Device`.
  **Nic není `RT-SAFE`.**

## Hlavičky

| Hlavička | Obsah |
|---|---|
| `ithaca/apssh/local_ui/local_service.h` | `LocalService` (snímek, akce, `errorBody`), `kTestApplication`, `kAccessApplication`, `kIncomingLimitMs` |
| `ithaca/apssh/local_ui/apssh_page.h` | `apsshPage()`, `findAsset()` – stránka `apssh gui` |

## Příklad

```cpp
#include <ithaca/apssh/local_ui/apssh_page.h>
#include <ithaca/apssh/local_ui/local_service.h>
#include <ithaca/ap/local_ui/local_ui.h>

auto service = ithaca::apssh::local_ui::LocalService::open(*device, {});    // device: device::Device
ithaca::apssh::local_ui::LocalUi::Options options;
options.assets = ithaca::apssh::local_ui::apsshPage().data();
options.asset_count = ithaca::apssh::local_ui::apsshPage().size();
auto ui = ithaca::apssh::local_ui::LocalUi::start(*service.value(), options);   // port 0, náhodný token
service.value()->start(/*connect=*/true);
std::printf("%s\n", ui.value()->url().c_str());   // http://127.0.0.1:<port>/#token=...
// ... do Ctrl+C ...
ui.value()->stop();
service.value()->close();
```

Celé použití je příkaz `gui` v `clients/cli/main.cpp`.

## Tajemství

Kódy z autentikátoru a heslo účtu cíle jdou jen parametrem do fasády; nejsou v logu profilu, ve
stavu, v událostech ani v textu chyby. Akce `exec` heslo navíc vyjme z rozebraného JSON a přepíše.
Spouštění příkazů z mých zařízení je jen v paměti. Program po startu zná **přístupové heslo** zvolené v terminálu
(aspoň 6 znaků, není to heslo účtu OS) a příkazy jsou pak **zapnuté**; vypnout je jde akcí `access/allow`.

## Rozložení stránky

Stránka řadí části podle použití (návrh a přesné texty: [gui-flow.md](gui-flow.md)): **Připojení** (`#view=service`),
Zařízení, Soubory, Tunely, Spojení, Příchozí, Mapa, Nastavení. Průvodce prvním připojením v části Připojení čte jen
dosavadní stav ze snímku (`settings.relay`, `connected`, `started`, `pending`, `registration`, `pairing_code_display`);
žádný nový stav služby. Je hotov, když `registration = registered` a `pending = none` – pak se schová a zbude řádek
„Setup is done“. Tlačítka „Create a new account…“ a „Add to an existing account…“ jsou zakázaná s viditelným důvodem
(žádný relay, nepřipojeno, připojování, jiná operace). Před novým založením účtu stránka vždy ukáže obecné varování
(relay se nemění, neprozrazuje, zda e-mail zná). Stav `registration = lost` má zkratku „Delete account from profile and
add again…“ (`account/reset`, pak přidání k existujícímu účtu). Testy stránky: `test_gui.py` (pořadí, prvky, texty)
a `test_local_service.cpp`.

## Akce a snímek

Cesty a ochranu dává `LocalUi` knihovny. `POST /api/<akce>`: odpověď 200 = nový snímek (u `exec`
výsledek příkazu), jinak chyba. Akce a jejich tělo (JSON objekt):

| Akce | Tělo |
|---|---|
| `connect`, `disconnect` | `{}` |
| `settings` | `{"values": {...}}` s klíči `relay`, `realm`, `role`, `name`, `log.level`, `language` (`en`\|`cs`) – `log.level` a `language` platí hned, ostatní odpojí, uloží a znovu připojí |
| `register`, `device-add` | `{"email"}` |
| `register/code`, `device-add/code` | `{"code"}` (číslice) |
| `register/cancel`, `device-add/confirm-pairing`, `device-add/discard`, `outcome/dismiss` | `{}` |
| `requests/approve`, `requests/reject` | `{"pairing_id"}` |
| `incoming/accept`, `incoming/reject`, `sessions/close` | `{"session_id"}` |
| `devices/rename` | `{"device_id", "name"}` |
| `devices/revoke`, `devices/end-access`, `access/revoke` | `{"device_id"}` |
| `devices/test` | `{"device_id", "size"}` (0 až 64 MiB; ozvěna + doba odezvy + propustnost) |
| `access/allow` | `{"allow": true\|false}` – zapnout jde jen s nastaveným přístupovým heslem (409 `no_access_password`) |
| `access/password` | `{"password"}` – vlastní přístupové heslo (aspoň 6 znaků, jen v paměti); nastaví ho, odvolá dosavadní povolení a zapne příkazy; chyby `invalid_access_password`, `test_verifier` |
| `exec` | `{"device_id", "command", "password"?}` – jeden pokus o heslo na volání; stdout i stderr se drží každý zvlášť nejvýš 256 KiB (zbytek se zahodí už při příjmu, `stdout_truncated` / `stderr_truncated`), takže zaplavený stdout nevytlačí stderr |
| `account/reset`, `service-key/forget` | `{}` |

Snímek: `status` (jako `Device::status`, navíc `settings.language`), `devices`, `pending_requests`,
`pending_incoming` (s `remaining_s`), `sessions`, `registration_code`, `failure`, `outcome`,
`tests`, `traffic` (po zařízeních: `received`, `sent`, `recent` = dvojice bajtů za posledních 60 s), `access` (dostupnost, účet, ověřovač, `password_set`, `password_min`, otisk klíče hostitele, povolení), `remote`, `log`
(technické řádky), `app_version`, `access_application`, `routes` (po zařízeních: cesta k relay
`measured_at`, `reached`, `hops` = `ttl`, `ip`, `name`, `ms`; mlčící skok má `ip` prázdné; a
sjednocený stav přímé cesty P2P: `path` = `"direct"` / `"relay"` / `"none"`, `direct_endpoint`,
`direct_reason`, `direct_detail`, `direct_active`, `direct_updated_at`, `direct_measured_at`,
`direct_reached`, `direct_hops`). Relace aplikace `route` se v
`pending_incoming` ani v `sessions` neukazují.

## Texty a jazyk

Služba **neposílá texty v češtině**. Každá chyba, výsledek a důvod nese **kód**, parametry a záložní
anglický text; stránku do angličtiny (výchozí) a češtiny překládá `app.js` podle kódu:

```json
{"error": "invalid_hex", "text": "Invalid device_id.", "params": {"field": "device_id"}}
```

- chybová odpověď (4xx/5xx): `error`, `text`, `params` – kódy výše a `invalid_field`, `invalid_code`,
  `invalid_hex`, `invalid_command`, `invalid_password`, `unknown_setting`, `setting_not_text`,
  `invalid_role`, `invalid_log_level`, `invalid_language`, `empty_name`, `invalid_test_size`,
  `invalid_allow`, `library_error`, `service_key_mismatch`, `server_role`, `test_running`,
  `exec_running`, `incoming_gone`, `application_unsupported`, `session_not_open`, `no_ssh`,
  `access_failed`, `no_grant`, `end_access_failed`, `unknown_action`, `not_found`, `not_json`,
  `not_object`;
- `failure`: `operation`, `error` (od relay `bad_code`, `expired`, `peer_offline`, `rate_limited`, …;
  místní `library_error`, `service_key_mismatch`), `text`, `params`, `at`;
- `outcome.code`: `registration_completed`, `registration_ended`, `device_add_completed`,
  `device_add_ended`, `account_lost`;
- `tests[…].error` ve fázi `failed`: `not_accepted`, `no_answer`, `echo_mismatch`, `returned_short`,
  `library_error`;
- `exec` s `ok: false`: `reason` = `password_required`, `bad_password`, `policy_denied`,
  `verifier_unavailable`, `host_key_mismatch`, `account_locked`, `password_expired`, `account_restricted`, `blocked` (`params.minutes`), `offline`, `timeout`,
  `library_error`.

Jazyk stránky: volba v Nastavení (uloží se v prohlížeči a pošle `settings` s `language` do profilu),
jinak `status.settings.language` z profilu, jinak angličtina. Program `apssh` má stejné pravidlo
pro své hlášky ([program.md](program.md#jazyk)).

## Bez SSH

S `APSSH_WITH_SSH=OFF` se komponenta přeloží také: snímek hlásí `access.available = false`, akce
`exec`, `access/allow`, `access/revoke` a `devices/end-access` vrací 409 `no_ssh` a stránka ovládání
příkazů ukáže jako nedostupné. Zbytek (účet, zařízení, zkouška spojení) funguje.

## Testy

| Test | Co ověřuje |
|---|---|
| `test_apssh_local_ui_local_service` | vložená stránka a typy obsahu; Host / Origin / Sec-Fetch-Site / token / metody / typ obsahu / JSON nad `LocalService`; snímek a kontrola vstupu akcí bez relay (jazyk, nastavení, kódy, hex, `exec`, `access/allow`) |
| `test_apssh_app_python` → `test_gui.py` | dva programy `apssh gui` proti malému relay na `127.0.0.1` (viz [program.md](program.md#testy)) |
