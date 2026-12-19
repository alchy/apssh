# Program `apssh`

`clients/cli/` (cíl `apssh` v `apssh/CMakeLists.txt`, vzniká v kořeni složky sestavení) nad fasádou
zařízení knihovny ithaca-lib (`deps/ithaca-lib/docs/api/ap_device.md`): celý průběh proti skutečnému
relay z příkazové řádky. Texty **anglicky, česky volbou** (viz Jazyk níže); kódy z telefonu a
potvrzení **jen z klávesnice** (standardní vstup), nikdy z argumentů.

```text
apssh [--profile <složka>] [--relay <jméno[:port]>] [--realm <realm>] [--name <jméno>]
      [--lang en|cs] [--timeout <s>] [--wait <s>] <příkaz> [argumenty]

  status                          profil, účet, připnutý klíč služby a stav spojení
  register <e-mail>               založí účet (první zařízení)
  device-add <e-mail>             přidá toto zařízení k účtu
  approve                         počká na žádost jiného zařízení a schválí ji / odmítne
  devices                         zařízení účtu (ověřený seznam + stav od relay)
  rename <zařízení> <jméno>       nové jméno zařízení
  revoke <zařízení> [--yes]       odvolá zařízení z účtu
  connect <zařízení> --size N | --send <soubor> | --echo
  listen [--once] [--allow-exec]  přijímá relace a vrací data (echo); s --allow-exec i vzdálené příkazy
  exec <zařízení> [--end-access] -- <příkaz>   vykoná příkaz na zařízení účtu
  gui [--port N] [--no-browser] [--no-connect]   webové rozhraní na 127.0.0.1 (otevře prohlížeč)
  reset-account [--yes]           smaže účet z profilu
  forget-service-key              zapomene připnutý klíč služby
```

Výpis cizích jmen je bezpečný pro terminál. Chat je samostatná aplikace apchat (repo apssh, složka `apchat/`).

`<zařízení>` je jméno ze seznamu nebo začátek `device_id` (aspoň 6 hex). `--relay`, `--realm` a
`--name` se uloží do profilu, příště nejsou potřeba. Výchozí realm nového profilu je `apssh` (vlastní realm aplikace; účty apssh a apchat jsou oddělené, i při stejném e-mailu); `--realm` ho přebíjí. `connect --size N` pošle N náhodných bajtů,
čeká je zpět (druhá strana běží `listen`), porovná a vypíše čas a propustnost; `--send` pošle
soubor, `--echo` řádky z klávesnice. Párovací kód a otisky se tisknou ve skupinách jako v okně.

## Jazyk

Jedno pravidlo pro program i rozhraní `gui`, platí první zadané:

1. volba `--lang en|cs` (uloží se do profilu jako nastavení `language`, příště platí sama),
2. proměnná prostředí `APSSH_LANGUAGE` (`en` / `cs`; přepisuje nastavení profilu jako každá
   proměnná `APSSH_*`),
3. nastavení profilu `language` (`Device::setSetting("language", ...)`, v rozhraní Nastavení),
4. jinak **angličtina**.

Mění se jen texty pro člověka. Návratové kódy, jména stavů (`registered`, `unregistered`) a JSON
rozhraní zůstávají stejné. Potvrzení přijímá `y`, `yes`, `a` i `ano` v obou jazycích. Webová
stránka má navíc vlastní volbu jazyka v prohlížeči (Nastavení → Jazyk), která má v tom prohlížeči
přednost před profilem.

## Webové rozhraní (`gui`)

```text
apssh [--profile <složka>] [--relay ...] [--name ...] [--lang en|cs] gui [--port N] [--no-browser] [--no-connect]
```

Spustí místní službu nad profilem (komponenta [`apssh_local_ui`](apssh_local_ui.md)), vypíše
odkaz `http://127.0.0.1:<port>/#token=<token>` a otevře výchozí prohlížeč (Windows `ShellExecute`,
Linux `xdg-open`, macOS `open`; s `--no-browser` ne). Stránka je **vložená v programu** – vedle
programu není žádný soubor. Naslouchá **vždy jen na 127.0.0.1** (jiná adresa nejde zadat);
`--port 0` (výchozí) vybere systém. `--no-connect` = po startu se k relay nepřipojí (připojí se
tlačítkem). Konec **Ctrl+C** (i Ctrl+Break / SIGTERM): služba zavře relace, službu příkazů a
profil, návratový kód 0. Druhý program nad stejným profilem skončí kódem 4.

- Odkaz nese **token sezení** (32 náhodných bajtů) ve fragmentu `#token=` – prohlížeč ho serveru
  neposílá; stránka ho dává do hlavičky `Authorization: Bearer`. Odkaz nesdílet.
- **Přístupové heslo:** po startu se program v terminálu zeptá na vlastní přístupové heslo (aspoň 6 znaků,
  dvakrát; jen v paměti, po každém startu znovu). Není to heslo účtu operačního systému ani PIN; ověřuje ho
  program sám. Po zadání je v rozhraní „Spouštění příkazů“ **zapnuté** (vypnout jde v části Připojení; vypnutí
  odvolá všechna povolení). Stejné heslo chce od volajícího první příkaz a stránka rozhraní.
- **Pořadí stránky podle použití:** Připojení (průvodce prvním připojením a účet, relay, příkazy z mých
  zařízení, log), Zařízení, akce (Soubory, Tunely, Spojení, Příchozí, Mapa), Nastavení. Průvodce a přesné
  důvody zakázaných tlačítek: [gui-flow.md](gui-flow.md). Terminál v okně zatím není; interaktivní
  terminál je v příkazové řádce `apssh shell <zařízení>`.
- `APSSH_TEST_ACCESS_PASSWORD` je **jen pro testy** a je aktivní pouze v sestavení s
  `-DAPSSH_ENABLE_TEST_HOOKS=ON` (v produkčním sestavení je vypnutá): hesla příkazů pak ověřuje
  testovací ověřovač knihovny (přijme přesně tuto hodnotu), ne systém. Program to vypíše jako
  varování a proměnnou z prostředí procesu smaže (příkazy ji nezdědí).

## Příkaz na jiném zařízení (`exec`)

Jen v sestavení s `APSSH_WITH_SSH=ON` (výchozí; jinak program vypíše, že SSH nemá).

```text
cíl:       apssh listen --allow-exec
volající:  apssh exec PC-pracovna -- hostname
```

- **Cíl** musí běžet s `--allow-exec`; bez něj `listen` každý vzdálený příkaz odmítne (volající
  uvidí „vzdálené příkazy nepovoluje“). Při startu vypíše účet, pod kterým se příkazy vykonají,
  a otisk klíče hostitele SSH.
- Příkaz (vše za `--`, slova spojená mezerou) vykoná shell účtu, pod kterým `listen` běží: Windows
  PowerShell (`pwsh`, jinak `powershell.exe`), jinde shell účtu. Výstup příkazu jde na stdout a
  stderr programu beze změny, **návratový kód programu je kód příkazu**; `255` = příkaz se
  nevykonal (spojení, heslo, zákaz), `2` = špatné použití.
- **Heslo:** při prvním příkazu chce cíl své **přístupové heslo** (to, které si majitel cíle zvolil při startu
  `listen --allow-exec` nebo `gui`; není to heslo účtu operačního systému). Program se zeptá
  na chybovém výstupu a čte z klávesnice **bez zobrazení** (není-li vstup klávesnice, vezme první
  řádek standardního vstupu). Heslo nejde zadat argumentem ani proměnnou prostředí a nikam se
  neukládá. Po správném hesle má toto zařízení na cíli povolení, dokud tam `listen` běží;
  `--end-access` ho po příkazu zruší. Tři špatná hesla = 15 minut blokace.
- Vlastní hlášky programu jdou u `exec` jen na chybový výstup.

| Návratový kód | Význam |
|---|---|
| 0 | hotovo |
| 1 | operace selhala (odmítnutí, špatný kód, nepotvrzeno) |
| 2 | špatné použití |
| 3 | spojení s relay se nepovedlo |
| 4 | profil nejde otevřít nebo zapsat (i `Busy` – profil drží jiný proces) |
| 5 | vypršel čas |

Proměnná `APSSH_TEST_ROOT_FILE` (cesta k certifikátu) je **jen pro testy** a je aktivní pouze
v sestavení s `-DAPSSH_ENABLE_TEST_HOOKS=ON` (v produkčním sestavení je vypnutá): certifikát relay
se ověřuje tímto kořenem místo úložiště systému a program to vypíše jako varování.

## Testy

| Test | Co ověřuje |
|---|---|
| `test_apssh_app_python` → `test_gui.py` | **dva programy `apssh gui`** proti stejnému relay, jen přes HTTP API: odkaz s tokenem, ochrana (401, 421, 403, 405, 413), proud událostí, zámek profilu (kód 4), registrace se špatným kódem, přidání se schválením, zkouška spojení přijatá i odmítnutá, příkaz s testovacím ověřovačem (zákaz → heslo chybí → špatné → správné → bez hesla → konec povolení), Ctrl+C = kód 0, tajemství nejsou v logu, výstupu ani odpovědích |
| `test_apssh_app_python` → `test_program.py` | **program `apssh` jako podproces** (kódy standardním vstupem) proti malému relay knihovny na `127.0.0.1`: registrace, přidání + schválení, seznam, `listen` + `connect --size 1048576`, přejmenování, odvolání, návratové kódy, jazyk |
| `test_apssh_app_python` → `test_access.py` | příkaz na jiném zařízení přes `apssh_app.Device.exec` i programem (`exec`, `shell`, `listen --allow-exec`), viz [apssh_access.md](apssh_access.md) |
