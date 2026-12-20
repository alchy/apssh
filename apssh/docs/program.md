# Program `apssh`

`clients/cli/` (cíl `apssh` v `apssh/CMakeLists.txt`, vzniká v kořeni složky sestavení) nad fasádou
zařízení knihovny ithaca-lib (`deps/ithaca-lib/docs/api/ap_device.md`): celý průběh proti skutečnému
relay z příkazové řádky i v nativním desktopovém okně (`apssh gui`). Texty příkazové řádky jsou
**anglicky, česky volbou** (viz Jazyk níže); kódy z telefonu a potvrzení se čtou **jen z klávesnice**
(standardní vstup), nikdy z argumentů.

```text
apssh [--profile <složka>] [--relay <jméno[:port]>] [--realm <realm>] [--name <jméno>]
      [--lang en|cs] [--proxy <p>] [--direct auto|off] [--timeout <s>] [--wait <s>]
      <příkaz> [argumenty]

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
  shell <zařízení>                interaktivní terminál na zařízení účtu (konec: exit nebo ~.)
  gui [--no-connect] [--hidden] [--frames N] [--screenshot <soubor>]   nativní desktopové okno
  route [počítač]                 routery na cestě k relay (nebo k zadanému počítači)
  route --device <zařízení>       cesta přes relay i přímá (P2P) cesta k zařízení účtu
  punch <zařízení>                vyzkouší přímou cestu (UDP přes NAT) k zařízení
  reset-account [--yes]           smaže účet z profilu
  forget-service-key              zapomene připnutý klíč služby
```

`<zařízení>` je jméno ze seznamu nebo začátek `device_id` (aspoň 6 hex). `--relay` (např.
`relay.example.test`), `--realm` a `--name` se uloží do profilu. Výchozí realm nového profilu je
`apssh` (vlastní realm aplikace; účty `apssh` a `apchat` jsou oddělené).

## Jazyk

Platí první zadané:

1. volba `--lang en|cs` (uloží se do profilu jako nastavení `language`),
2. proměnná prostředí `APSSH_LANGUAGE` (`en` / `cs`),
3. nastavení profilu `language`,
4. jinak **angličtina** pro výpisy CLI (nativní okno `apssh gui` má české uživatelské rozhraní s diakritikou).

## Nativní desktopové rozhraní (`apssh gui`)

Jen v sestavení s `APSSH_WITH_GUI=ON` (výchozí na Windows, Linuxu a macOS).

```text
apssh [--profile <složka>] [--relay relay.example.test] [--name ...] gui [--no-connect] [--hidden] [--frames N] [--screenshot out.png]
```

Spustí nativní desktopové okno nad `ithaca::gui` (komponenta [`apssh_gui`](apssh_gui.md)):
výchozí motiv `NocturnoDark`, 6stavový diagnostický pruh brány (včetně nezavíratelného MITM
`DangerLocked`), průvodce R1/R2 s QR kódem, přehled zařízení, plátno mapy cest, terminál pro
vzdálený příkaz (`exec`) a správu příchozí služby `AccessService`.

- `--no-connect`: po startu okna se automaticky nepřipojuje k relay bráně.
- `--hidden`, `--frames N`, `--screenshot <soubor.png>`: přepínače předané přímo `ithaca::gui::runApp`
  pro automatizované testy a snímky okna bez obsluhy.
- Druhý proces nad stejným profilem skončí návratovým kódem `4` (profil je zamčený).

## Příkaz na jiném zařízení (`exec`)

Jen v sestavení s `APSSH_WITH_SSH=ON` (výchozí).

```text
cíl:       apssh listen --allow-exec
volající:  apssh exec PC-pracovna -- hostname
```

- **Cíl** musí běžet s `--allow-exec` (nebo mít povolené `allow_exec` v `apssh gui`).
- **Heslo:** při prvním příkazu vyžaduje cíl své přístupové heslo; čte se z klávesnice bez zobrazení
  a drží se pouze v `SecretBytes`. Po úspěšném ověření získá volající zařízení povolení v paměti
  cíle (do odvolání, vypnutí `allow_exec`, odebrání zařízení z účtu nebo ukončení cíle).

| Návratový kód | Význam |
|---|---|
| 0 | hotovo |
| 1 | operace selhala (odmítnutí, špatný kód, nepotvrzeno) |
| 2 | špatné použití |
| 3 | spojení s relay se nepovedlo |
| 4 | profil nejde otevřít nebo zapsat (včetně `Busy` – profil drží jiný proces) |
| 5 | vypršel čas |

## Testy

| Test | Co ověřuje |
|---|---|
| `test_apssh_gui_gui_app` | bezokenní C++ UI testy `apssh_gui` nad `ithaca::gui::AppHost` (`headless = true`) |
| `test_apssh_app_python` → `test_gui.py` | nativní `apssh gui --hidden --frames 3`, `--screenshot`, zámek profilu a spojení přes HTTP proxy |
| `test_apssh_app_python` → `test_program.py` | program `apssh` jako podproces proti lokálnímu relay na `127.0.0.1` |
| `test_apssh_app_python` → `test_access.py` | vzdálený přístup přes `apssh_app` i CLI (`exec`, `shell`, `listen --allow-exec`, okamžité odvolání) |
