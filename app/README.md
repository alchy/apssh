# apssh – místní služba s webovým rozhraním

Jeden proces, který **drží profil zařízení a jeho spojení s relay** (jediný vlastník profilu –
`apssh.Device` z `deps/ithaca-lib`) a nabízí rozhraní podle návrhu
[`docs/gui/apssh-gui.html`](../docs/gui/apssh-gui.html) v prohlížeči. Aplikační vrstva je jen
Python nad fasádou; žádnou logiku protokolu nemá.

```
app/
  apssh_app/
    __main__.py   spuštění, přepínače, token sezení
    service.py    fasáda Device: čerpadlo událostí, snímek stavu, registrace, přidání, zkouška spojení, ozvěna
    web.py        HTTP API (aiohttp), proud událostí, bezpečnost
    static/       stránka: index.html, app.css (styly návrhu + doplňky), app.js (objekt backend)
  tests/          pytest: celý průběh dvou služeb, bezpečnost, stránka
```

## Spuštění (Windows PowerShell)

Profil patří **mimo repozitář** (obsahuje klíč zařízení). Jedna složka = jedno zařízení; dva profily
na jednom stroji jsou dvě zařízení (zkušební sestava M1a).

```powershell
cd C:\cesta\k\apssh\app
py -3 -m venv $env:LOCALAPPDATA\apssh-app\venv
& $env:LOCALAPPDATA\apssh-app\venv\Scripts\python.exe -m pip install -r requirements.txt

# knihovnu najde sama v deps\ithaca-lib\build*\apssh; jinou kopii určí APSSH_LIBRARY
$env:APSSH_LIBRARY = "C:\cesta\k\apssh.dll"      # volitelné

& $env:LOCALAPPDATA\apssh-app\venv\Scripts\python.exe -m apssh_app `
    --profile $env:LOCALAPPDATA\apssh-profily\pc --relay relay.example.org
```

Služba vypíše odkaz `http://127.0.0.1:<port>/#token=…` a otevře ho v prohlížeči (`--no-browser`
neotevře). `--relay`, `--realm`, `--name` a `--role` se uloží do profilu, příště nejsou potřeba.
Po startu se služba sama připojí k relay (`--no-connect` ne). Konec: Ctrl+C.

Druhé zařízení na témže stroji: druhá konzole, jiný `--profile`. Pak v prvním okně **Založit účet**
(e-mail, odkaz v e-mailu, kód z autentikátoru), ve druhém **Přidat k existujícímu účtu** (e-mail,
kód z autentikátoru, párovací kód) a v prvním žádost schválit (párovací kódy se musí shodovat).
Na kartě druhého zařízení pak **Ověřit spojení** – na druhé straně v části Příchozí **Přijmout**
(do 30 s). Výsledek: doba sestavení, ozvěna (medián 5 malých bloků) a 1 MiB tam i zpět.

| Přepínač | Význam |
|---|---|
| `--profile <složka>` | profil (výchozí `ITHACA_CONFIG_DIR`, jinak výchozí složka uživatele) |
| `--relay`, `--realm`, `--name`, `--role` | nastavení profilu (uloží se) |
| `--listen <adresa>`, `--port <port>` | rozhraní; výchozí `127.0.0.1` a volný port |
| `--allow-remote` | dovolí `--listen` na jiné než místní adrese (jen kontejner) |
| `--allowed-host <jméno:port>` | další povolený `Host` (přesměrovaný port) |
| `--no-browser`, `--no-connect` | neotevírat prohlížeč / nepřipojovat se po startu |

Návratové kódy: 0 hotovo, 2 špatné použití, 4 profil nejde otevřít (i když ho drží jiný proces).

## Bezpečnost

Rozhraní ovládá zařízení (registrace, schválení nového zařízení, odvolání), proto:

- **Naslouchá jen na `127.0.0.1`.** Jiná adresa jen s výslovným `--allow-remote` a s varováním.
- **Token sezení** (256 bitů, `secrets`) vzniká při každém startu, je **jen v paměti** služby a ve
  vypsaném odkazu. Do stránky ho přinese **fragment** `#token=…` – ten prohlížeč serveru nikdy
  nepošle a stránka ho hned smaže z adresy (zůstane v `sessionStorage` panelu). Každý požadavek
  na `/api/` ho nese v hlavičce `Authorization: Bearer`; token v adrese ani v cookie neplatí
  (cookie by prohlížeč posílal i jiným službám na `127.0.0.1`).
- **Host** musí být `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` nebo `--allowed-host`
  (ochrana proti DNS rebinding). **Origin**, když je, musí být týž původ; `Sec-Fetch-Site` jiné
  než `same-origin`/`none` se odmítne (CSRF). Akce jen `POST` s `application/json` (formulář jiné
  stránky ji neodešle), tělo nejvýš 64 KiB. **Žádné CORS** – `OPTIONS` neexistuje.
- Stránka (`/`, `/app.js`, `/app.css`) je statická a bez dat; obslouží se bez tokenu, ale jen se
  správným `Host`. CSP `default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`,
  žádné vnější zdroje ani inline skript. Řetězce ze sítě (jména zařízení, adresy, chyby) jdou do
  stránky jen jako text (`textContent`), nikdy jako HTML – hlídá to test.
- **Kódy z autentikátoru** jdou jen tělem požadavku do fasády; služba je nikam neukládá a nic
  neloguje (žádný access log). „Poslední události“ berou z událostí jen vyjmenovaná pole bez kódů.
  Test ověří, že kódy ani e-mail nejsou v `apssh.log` profilu ani ve výpisu služby.
- Profil smí mít otevřený jediný proces (zámek fasády); druhá služba nad stejnou složkou skončí kódem 4.

Zbývá vědomě: loopback TCP není oddělený podle uživatele (na sdíleném stroji se k portu dostane
i jiný místní uživatel – zastaví ho jen token). Specifikace (B1) chce pro `apssh call` IPC jen pro
stejného uživatele (pojmenovaná roura s ACL / unixový soket `0600`); pro prohlížeč to nejde.

## Co zatím není

Fasáda umí účet, zařízení a šifrovanou relaci mezi zařízeními. V rozhraní je proto označené
„zatím není“ (tlačítka vypnutá, sekce s vysvětlením), nic se nepředstírá:

- **terminál, soubory (sftp), tunely, obrazovka** – potřebují SSH nad relací;
- **heslo účtu OS při prvním spojení a povolení** (B2) – v části Příchozí jde přijmout jen zkoušku
  spojení (aplikace `apsshtest`, ozvěna – totéž co `apssh listen`); jiné aplikace jen odmítnout;
- **přímá cesta** (vše jde přes relay), **angličtina**, **e-mail účtu** v hlavičce (fasáda ho ve
  stavu nemá – ukazuje se `user_id`).

## Testy

```powershell
cd C:\cesta\k\apssh\app
& $env:LOCALAPPDATA\apssh-app\venv\Scripts\python.exe -m pytest tests -q -p no:cacheprovider
```

`tests/test_flow.py` spustí testovací relay knihovny
(`deps/ithaca-lib/python/tests/apssh_api/device_relay.py` – automat `ControlServer` za testovacím
TLS + WebSocket serverem na 127.0.0.1) a dvě služby jako podprocesy se dvěma profily: registrace
(i špatný kód), přidání se schválením a shodou párovacího kódu, ověření spojení (256 KiB tam i zpět),
odmítnutá zkouška, přejmenování, žádná tajemství v logu. `tests/test_security.py`: bez tokenu,
špatný token, token v adrese, cizí `Host`/`Origin`/`Sec-Fetch-Site`, žádné CORS, `text/plain`,
velké tělo, naslouchání mimo loopback, zámek profilu. `tests/test_page.py`: `app.css` = styly návrhu,
žádné vnější zdroje ani inline kód, žádné `innerHTML`.

Proměnná `APSSH_TEST_ROOT_FILE` (cesta k certifikátu) je **jen pro testy**: certifikát relay se
ověřuje tímto kořenem a služba to vypíše jako varování.

## V kontejneru

Stejná služba, jen rozhraní naslouchá uvnitř kontejneru na všech adresách a ven jde port jen na
loopback hostitele:

```sh
# uvnitř kontejneru (profil na svazku, prohlížeč se neotevírá)
python -m apssh_app --profile /data/profile --relay relay.example.org \
    --listen 0.0.0.0 --port 8080 --allow-remote --no-browser --allowed-host localhost:18080

# na hostiteli
docker run -p 127.0.0.1:18080:8080 -v apssh-profile:/data <obraz>
```

Odkaz s tokenem je ve výpisu kontejneru (`docker logs`) – kdo čte logy kontejneru, ovládá zařízení;
token se mění s každým startem. `--allowed-host` musí odpovídat tomu, co uživatel píše do prohlížeče
(port na hostiteli). Spojení prohlížeč–kontejner je nešifrované HTTP, proto port jen na
`127.0.0.1` hostitele (nebo před to TLS proxy). Terminál v prohlížeči přijde s SSH nad relací.
