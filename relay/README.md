# ap-relay

Nedůvěryhodný prostředník protokolu ap (dříve apssh): drží řídicí spojení zařízení, vede registraci
(R1, R3) a přidání zařízení (R2), páruje datové nohy a přelévá jejich bajty.
Relay **nic nepodepisuje, o adrese zařízení nerozhoduje a obsah nevidí** (zákon 2).
Veškerá logika protokolu je v jádru knihovny ithaca-lib (`ithaca.ap.server.ControlServer`,
jedno na řídicí spojení): obal Noise NK, kodek, stavy spojení, kontrola zpráv,
pravidla seznamu zařízení, tabulka oprávnění a kodér událostí logu. Jádro vydává
**příkazy** (`ithaca.ap.server.COMMANDS`) a relay na každý vrátí výsledek
(`ithaca.ap.server.result`). Relay sám dělá jen to, co potřebuje Redis, síť nebo
e-mail: účty, sloty, registraci, párování, TOTP, limity, přítomnost, relace,
doručení oznámení mezi spojeními, datovou nohu, stránky a konzoli.

Řídicí spojení v relay:

```
WebSocket ──bajty──▶ ControlServer.receive ──take_commands──▶ vyřizovač (Redis, TOTP, limity)
    ▲                                                            │ result(...)
    └──take_output◀── ControlServer ◀──complete / notify / close─┘
          take_log ──▶ provozní log a audit (řádek přes relay_line)
```

Stav: M1 (jeden uzel), testy proti skutečnému jádru. Bez jádra relay odmítne
start hláškou „jádro protokolu není k dispozici“.

## Struktura

| Soubor | Co dělá |
|---|---|
| `ap_relay/core.py` | Jediné místo, které importuje `ithaca.ap`: načtení jádra (`create_relay_core`), `result`, kodér událostí, `describe_device_list`; bez balíčku jasná chyba. |
| `ap_relay/config.py` | Konfigurace `conf.d/*.json` (plochá, A2) a tajemství **jen** z proměnných prostředí. |
| `ap_relay/keys.py` | Všechny klíče Redisu (popis v `docs/redis-keys.md`). |
| `ap_relay/store.py` | Operace nad Redisem: realmy a sloty, účty, seznamy, záznamy registrace a párování, relace, přítomnost. |
| `ap_relay/secret_box.py` | AES-256-GCM pro tajemství TOTP (AAD = vlastník). |
| `ap_relay/totp.py` | TOTP (okno ±1, anti-replay po krocích), QR jako SVG/text. |
| `ap_relay/limits.py` | Limity (pevné okno), blok po 3 chybných kódech (15 min). |
| `ap_relay/addresses.py` | Hlavička proxy, normalizace adres, IPv6 po /64. |
| `ap_relay/events.py` | Provozní log a audit: řádky z `take_log()` jádra i vlastní události relay (kodér jádra, katalog `ap-log-events.md`). |
| `ap_relay/mailer.py` | SMTP (STARTTLS, přihlášení) a texty e-mailů CS+EN. |
| `ap_relay/context.py` | Společné závislosti, meze protokolu, místní rejstřík spojení. |
| `ap_relay/control.py` | Řídicí WebSocket nad `ControlServer`: bajty, časovač (`next_wake_ms` / `tick`), tabulka vyřizovačů příkazů, fronta doručení od jiných spojení, úklid po konci. |
| `ap_relay/hello.py` | Příkazy `lookup_device`, `store_device_list`, `session_ready`, `refresh_presence`. |
| `ap_relay/registration.py` | R1/R3: `start_registration`, `verify_registration_code`, `create_account`, `cancel_registration`; e-mailová upozornění. |
| `ap_relay/registration_page.py` | Stránka `/reg/<token>`: GET jen ukáže, POST potvrdí; QR nebo „stávající autentikátor“. |
| `ap_relay/device_add.py` | R2: `start_device_add`, `verify_device_add_code`, `approve_device_add`, `reject_device_add`; rozeslání počítačům, e-mail „nové zařízení“. |
| `ap_relay/connect.py` | `open_session` → `incoming_session`, dva jednorázové tokeny nohy. |
| `ap_relay/leg.py` | Datová noha: token, spárování do 30 s (do té doby drží nejvýš 4 KiB, víc = kód 1009), přelévání se zpětným tlakem, 4001/4002, bajty a důvod konce (`peer` / `network` / `protocol_error` / `pair_timeout`) v auditu `session_close`. |
| `ap_relay/expiry.py` | Vypršení registrací a párování (sweeper) – oznámí zařízení i počítačům, které žádost dostaly. |
| `ap_relay/broadcast.py` | `device_list_update` a `devices_status` zařízením účtu. |
| `ap_relay/home_page.py`, `downloads.py` | Úvodní stránka `/` (stažení programů `apssh` a `apchat`, návod s příkazy pro tento relay, upozornění k důvěře, TODO) a `GET /download/<soubor>` jen ze souborů manifestu; `downloads.py` čte a ověřuje manifest a při stavbě obrazu balí programy (sám spustitelný skript). |
| `ap_relay/public_api.py` | `GET /ap/v1/compat`, `/ap/v1/realms`, `/healthz`; strážce `X-Ap-Proxy`. |
| `ap_relay/admin_accounts.py`, `admin_console.py` | Správce `relay-admin` (dva po sobě jdoucí kódy) a konzole: audit, provozní log, sloty a zámek. |
| `ap_relay/pages.py`, `templates/`, `translations/` | Stránky (Jinja2, autoescape), CS/EN. |
| `ap_relay/app.py`, `__main__.py` | Složení aplikací a CLI `serve` / `admin-create`. |
| `tests/` | pytest proti skutečnému jádru: zařízení = `ithaca.ap.core.ControlClient` přes skutečný WebSocket, relace = dvě `ithaca.ap.core.DeviceSession` přes datovou nohu relay; fakeredis, falešné hodiny, zachytávaný e-mail. `test_live_tool.py` pustí relay na `127.0.0.1` se skutečnými hodinami a projde nástroj živé zkoušky `tools/live/ap_live.py`. |
| `deploy/` | Obrazy, wrappery, systemd, nginx, instalace; `build-windows-client.ps1` (balík apssh + apchat pro Windows do `dist/`), `client-readme.txt` (README.txt v balíčcích ke stažení, pro oba programy). |
| `requirements.lock` | Zamčené závislosti obrazu s kontrolními součty (Linux x86_64, CPython 3.12). |
| `dist/` | Sestavení programu pro Windows pro příští obraz (není v gitu). |
| `layers.json` | Vrstvy pro `codemap.py --lint` (komponenty `relay`, `relay_tests`, `relay_deploy`). |

## Konfigurace

`conf.d/*.json` se slučují podle jména souboru; klíč smí být jen v jednom
souboru, neznámý klíč nebo špatný typ = start selže. Ukázka:
`deploy/conf.d/10-relay.json`. Hlavní klíče: `node`, `public_host`, `listen`,
`console.listen`, `console.secure_cookie`, `console.session_minutes`,
`minimum_client_version`, `redis.socket` / `redis.url`, `redis.username`,
`smtp.*`, `log.level`, `log.stream_lines`, `audit.retention_days`,
`admin.realm`, `admin.name`, `realm.<jméno>.slots_total`, `realm.<jméno>.locked`,
`realm.<jméno>.client_role_applications`, `realm.<jméno>.contacts`, `realm.<jméno>.max_devices`,
`realm.<jméno>.max_devices_replacement_hours`,
`contacts.max_edges`,
`download.directory` (výchozí `/opt/ap/download` – složka programů ke stažení v obrazu),
`connect.client_role_applications` (viz níže). Konfigurace je plochá; hodnota smí být
seznam, ale jen z textů.

**Aplikace pro zařízení s rolí `client`.** Na zařízení s rolí `client` (notebook, telefon) se
relace otevírat nesmí – kromě aplikací ze seznamu `connect.client_role_applications`
(výchozí `[]`, tedy žádná). Seznam lze dát i na jeden realm:
`realm.<jméno>.client_role_applications` platí jen v něm a přebíjí globální seznam, ten platí
v realmech bez vlastního. Každá aplikace má vlastní realm (apssh `apssh`, apchat `apchat`),
a proto ukázka nasazení (`deploy/conf.d/10-relay.json`) uvádí `["chat"]` jen u realmu `apchat`;
realm `apssh` seznam nemá. Relay jména aplikací v kódu nemá. Když seznam není prázdný, relay
sám přidá vyhrazenou pomocnou aplikaci protokolu `direct` (domluva přímé cesty) – stejné pravidlo
jako fasáda zařízení v knihovně (`Device::Options::client_role_applications`); `direct` proto
v seznamu být nesmí (start selže). Jména aplikací mají tvar `[a-z][a-z0-9]{0,31}`.

**Úvod do kontaktu a počet zařízení.** `realm.<jméno>.contacts` (výchozí `false`) zapíná v realmu
pozvánky mezi účty a spojení po hraně (zprávy `invite_*`, `contact_*`, `ap-messages.md` kap. 7.3
v knihovně); ukázka ho zapíná jen u `apchat`. Relay vidí jen úchyt a boxy pozvánky, tajemství nezná.
`contacts.max_edges` (1 … 512, výchozí 512) je nejvyšší počet kontaktů účtu (`contact_limit`).
`realm.<jméno>.max_devices` (0 … 64, 0 = bez meze; ukázka `apchat` 1, `apssh` 0) je nejvyšší počet
zařízení účtu: relay jej hlídá při žádosti o přidání (po kódu z telefonu) a znovu při schválení
(chyba `device_limit`); první zařízení nového účtu se nepočítá. Kód: `ap_relay/device_add.py`.

**Nahrazení zařízení na limitu.** `realm.<jméno>.max_devices_replacement_hours` (0 … 720, výchozí
0 = vypnuto; ukázka `apchat` 24) dovolí účtu na limitu držet **jedno** druhé zařízení (limit + 1)
jen jako nahrazení; třetí zařízení se odmítne vždy (`device_limit`), druhé bez zapnutí také.
Nahrazení se dokončí odvoláním původního zařízení (`revoke`, na kterémkoli ze dvou), po kterém je účet
zase na limitu; odvolá-li se naopak to nové, nahrazení se zruší. Nedokončí-li se do lhůty, relay
**novější** zařízení vyřadí: zavře mu spojení (`bye revoked`), při dalším `hello` ho nevede jako
zařízení účtu a v `devices_status` mu dá `replacement_expires_in = 0` (do lhůty tam je zbývající čas).
Relay nemá uživatelský klíč, takže z podepsaného seznamu ho neodstraní: to udělá `revoke` počítače
účtu (apchat po `devices_status`). Do dokončení nahrazující zařízení **nesmí** žádné `invite_*`,
`contact_remove`, `contact_list`, `connect` na zařízení kontaktu, kontakt se na ně také nedostane
(vše `not_allowed`) a nedostává oznámení o pozvánkách; uvnitř účtu (apssh, spojení mezi zařízeními
účtu) smí vše. Kód: `ap_relay/replacement.py`, rozhodnutí vlastníka: `apchat/docs/contacts.md`, kap. 15, bod 8.

**Realmy aplikací.** Každá aplikace má vlastní realm, podle něhož se zařízení registruje:
apssh `apssh`, apchat `apchat`. Stejný e-mail v obou je dvojí účet; zařízení jednoho realmu
druhý nevidí a nespojí se s ním. Ukázka má oba realmy se 256 sloty.

**Realm správce musí být mezi realmy.** `admin.realm` (výchozí `ap`; v ukázce `apssh`) je realm
účtu konzole `relay-admin` a výchozí realm pohledu na audit; konzole spravuje všechny realmy.
Musí mít vlastní `realm.<jméno>.*`, jinak start skončí hláškou
„admin.realm … není mezi realmy“. Další uživatelský realm patří do
vlastního souboru (JSON nemá komentáře a klíč smí být jen v jednom souboru), např.
`conf.d/20-realm-firma.json`:

```json
{
  "realm.firma.slots_total": 16,
  "realm.firma.locked": false
}
```

Tajemství jen z prostředí (chybějící = start selže a chybu pojmenuje):

| Proměnná | Obsah |
|---|---|
| `AP_RELAY_SERVICE_KEY` | soukromý klíč služby X25519, base64 32 B |
| `AP_RELAY_TOTP_KEY` | klíč AES-256-GCM pro tajemství TOTP, base64 32 B |
| `AP_RELAY_SMTP_PASSWORD` | heslo SMTP; smí být prázdné, dokud `smtp.username` není nastaveno (bez přihlášení k poště) |
| `AP_RELAY_PROXY_SECRET` | hodnota hlavičky `X-Ap-Proxy`, kterou nastavuje nginx |
| `AP_RELAY_REDIS_PASSWORD` | heslo uživatele `ap-relay` v Redisu |

## Testy

Testy potřebují skutečné jádro: balíček `../deps/ithaca-lib/python/ithaca/ap` (`ithaca.ap`)
(pytest ho najde sám přes `pythonpath`) a sdílenou knihovnu `ap`
(`deps/ithaca-lib/build*/ap/` nebo cesta v `AP_LIBRARY`). Knihovnu postaví
`./ithaca-lib-run.sh build` (Windows `.\ithaca-lib-run.ps1 build`) v `deps/ithaca-lib`.

```
cd relay
python -m venv .venv            # mimo repozitář, např. do dočasné složky
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest
```

Bez jádra testy hned skončí s vysvětlením. Neběží proti žádnému serveru,
Redisu ani SMTP. Časové meze spojení testy posouvají samy (`Timing(timers=False)`,
`relay.tick()`), v provozu je řídí časovač spojení.

## Spuštění

```
python -m ap_relay serve --conf /etc/ap-relay/conf.d
python -m ap_relay admin-create --conf /etc/ap-relay/conf.d     # jednou, ukáže QR
```

Provoz v kontejnerech: `deploy/container-install-ap-relay.sh` (pak kroky,
které vypíše; celý postup od holého serveru je v `relay-deploy.html`). Relay i Redis běží pod jedním
zamčeným účtem (výchozí jméno ve skriptu `apssh-relay`, na dedikovaném serveru `containers` přes
`--user containers --home /home/containers`), Redis jen na unixovém soketu v `~/ipc/`, relay na
`127.0.0.1:23101`, konzole na `127.0.0.1:23100` (jen SSH tunel).

## Provoz

Zkušenosti z prvního nasazení na zkušební server (Rocky Linux 10, rootless podman 6, účet
služby `apssh-relay` (výchozí jméno skriptu; dnes `containers`), před relay nginx s TLS). Jméno serveru ani adresy sem nepatří –
v příkladech je `<relay>`.

### Obrazy

Staví se napoprvé pod účtem služby z kořene `relay/` (obraz relay v první fázi přeloží
`libap.so` z `ithaca-lib`, proto trvá déle):

```
deploy/container-build-ap-redis.sh
deploy/container-build-ap-relay.sh
podman image prune          # mezistupeň sestavení relay (~650 MB) už není potřeba
```

Výsledný obraz relay má asi 177 MB. Každé nové sestavení nechá nový nepojmenovaný
mezistupeň – `podman image prune` patří za každé sestavení.

### Tajemství

Generují se **přímo na serveru** do souborů `0600` (nikdy přes schránku, chat ani git).
Heslo Redisu je ve **dvou souborech se stejnou hodnotou**: `ap-relay.env` pro relay,
`ap-redis.env` pro vstupní skript Redisu, který z něj zapíše ACL do tmpfs. Pod účtem služby:

```sh
umask 077
cd ~/secrets
REDIS_PASSWORD=$(head -c 32 /dev/urandom | base64)
{
  echo "AP_RELAY_SERVICE_KEY=$(head -c 32 /dev/urandom | base64)"
  echo "AP_RELAY_TOTP_KEY=$(head -c 32 /dev/urandom | base64)"
  echo "AP_RELAY_SMTP_PASSWORD="
  echo "AP_RELAY_PROXY_SECRET=$(head -c 32 /dev/urandom | base64)"
  echo "AP_RELAY_REDIS_PASSWORD=$REDIS_PASSWORD"
} > ap-relay.env
echo "AP_RELAY_REDIS_PASSWORD=$REDIS_PASSWORD" > ap-redis.env
unset REDIS_PASSWORD
chmod 0600 ap-relay.env ap-redis.env
```

Heslo SMTP doplní správce ručně editorem na serveru. Hodnotu `AP_RELAY_PROXY_SECRET`
musí znát i nginx (hlavička `X-Ap-Proxy`, vzor `deploy/nginx-ap-relay-secret.conf.example`); soubor
`/etc/nginx/ap-relay-secret.conf` má práva `0640 root:nginx` (celý nginx běží pod účtem `nginx`). Klíč služby se po registraci prvních zařízení nemění
(zařízení si ho pamatují); klíč TOTP se nemění vůbec (bez něj nejdou přečíst tajemství TOTP
v Redisu).

### Redis a tmpfs

Rootless podman u `--tmpfs` nezná volby `uid=` / `gid=`; tmpfs `/run/ap-redis` (ACL
soubor s heslem) má proto `mode=1777` a vstupní skript zakládá soubor s `umask 077`
(`deploy/ap-redis-container`, `deploy/redis-entrypoint.sh`).

### Start: systemd, nebo ručně

Wrappery spouštějí kontejnery s `--rm` (vždy čistý kontejner z obrazu). **Po restartu stroje
proto bez systemd nic nenaběhne.** Dvě cesty:

1. **Jednotky systemd** – trvalý provoz, instalace vyžaduje správce:
   `sudo deploy/container-install-ap-relay.sh` zapíše jednotky `ap-redis.service`
   a `ap-relay@.service` (UID a domov účtu dosadí), pak
   `sudo systemctl enable --now ap-redis ap-relay@1`. Start při bootu, restart při
   chybě po 5 s, `podman rm -f` po zastavení.
2. **Ručně pod účtem služby** – bez práv správce (např. než správce jednotky nainstaluje).
   Účet má linger, takže kontejnery běží i po odhlášení, ale jen do restartu stroje:

   ```sh
   export XDG_RUNTIME_DIR=/run/user/$(id -u)
   ap-redis-container            # bez --foreground běží na pozadí
   ap-relay-container --node 1
   podman ps                        # oba kontejnery „healthy“ do ~30 s
   ```

   Zastavení: `podman stop ap-relay-1 ap-redis`. Po restartu stroje znovu ručně.

### Kontrola zvenku

```sh
curl -s 'https://<relay>/healthz'
curl -s 'https://<relay>/ap/v1/compat?client_version=0.1.0'
#  {"compatible": true, "relay_version": "0.1.0", "minimum_client_version": "0.1.0", "service_key": "…"}
curl -si 'https://<relay>/ap/v1/compat'
#  HTTP 400 {"error":"invalid"} – bez client_version (nebo s neplatnou verzí) je to správně
curl -s 'https://<relay>/ap/v1/realms'
```

Řídicí spojení a `hello` nového zařízení: `tools/live/hello_probe.py <relay>`. Celý průběh
(registrace, přidání zařízení, spojení s přenosem dat, stav): `tools/live/ap_live.py`,
postup v `tools/live/README.md` (potřebuje funkční poštu relay).

## Programy ke stažení (stránka `/`)

**Jeden balík na systém nese oba programy vedle sebe:** `apssh` (vzdálený přístup, složka `apssh/`)
a `apchat` (chat mezi zařízeními účtu, složka `apchat/`), oba z repozitáře aplikací `apssh` nad
knihovnou `ithaca-lib`; jeden `README.txt` pro oba (česky a anglicky pro apchat: spuštění, přidání
k účtu, druhý počítač, poznámka; profily `.ithaca-config/apssh` a `.ithaca-config/apchat`) a všechny
licence. Stránka má jednu položku ke stažení na systém a krátký návod pro apchat. Manifest
(`manifest.json`) i JSON sestavení pro Windows uvádějí `programs`, `library_commit` (+ `version`
= verze knihovny, kterou hlásí `apssh status`), `apps_commit` a `apchat_version`.

**Připnutí zdrojů:** `ARG ITHACA_LIB_COMMIT` = pushnutý commit `ithaca-lib` (`ITHACA_LIB_REPOSITORY`),
`ARG APPS_COMMIT` = pushnutý commit repozitáře aplikací `apssh` (`APPS_REPOSITORY`) se složkami
`apssh/` a `apchat/`. Stavba (obraz i skript pro Windows) oba stáhne z repozitářů – ne z pracovní
kopie, takže kontext obrazu zůstává `relay/` a stavba nezávisí na necommitnutých souborech – a ověří,
že podmodul `deps/ithaca-lib` v `APPS_COMMIT` ukazuje právě na `ITHACA_LIB_COMMIT` (`git ls-tree`).
Commit s Containerfile nemůže obsahovat sám sebe, proto `APPS_COMMIT` ukazuje na dřívější commit
(se stejnými zdroji obou programů); při změně programů: commit a push, pak připnout jeho hash.
Odkazy na zdroje (stránka, `README.txt`) vedou do repozitáře aplikací na `APPS_COMMIT`
(`…/tree/<commit>/apssh`, `…/apchat`, dokumentace programu `apssh/docs/program.md`) a do
`ithaca-lib` na `ITHACA_LIB_COMMIT`.

Relay na adrese bez cesty ukáže stránku se stažením programů a základním návodem
(`register`, `device-add` + `approve`, `listen` + `connect`, `listen --allow-exec` + `exec`) s příkazy pro tento relay
(`public_host`), PowerShell i shell. Soubory leží v obrazu v `/opt/ap/download` s manifestem
(`manifest.json`: soubor, systém, velikost, SHA-256, commit knihovny, verze, datum, u Linuxu
nejvyšší potřebná verze glibc). Relay při startu každý soubor ověří proti manifestu; co neprojde,
nenabízí. `GET /download/<soubor>` vydá jen soubor z manifestu (`Content-Disposition: attachment`),
cokoli jiného je 404. Limity: stránka 60/min, stažení 30/h na adresu (IPv6 po /64); katalog logu
pro stránku ani stažení událost nemá (ani hodnotu `throttle_limit`), proto se nelogují.

Program `apssh` se staví ze složky `apssh/` repozitáře aplikací (commit `APPS_COMMIT`) **s SSH** (`APSSH_WITH_SSH=ON`: `exec`, `listen --allow-exec`)
a balík nese **jediný spustitelný soubor** – libssh (LGPL-2.1) je v programu zakompilovaná. Balík
obsahuje `README.txt` (požadavky, návod včetně `exec` s upozorněním, poznámka o licenci a postup,
jak si program sestavit s vlastní verzí libssh ze zdrojů na přesném commitu) a `licenses/`
(libssh `COPYING`, `BSD`, `AUTHORS` z `apssh/3rd-party/libssh` repozitáře aplikací; Mbed TLS
`LICENSE`, nlohmann/json `LICENSE.MIT` a KCP `LICENSE` z `3rd-party/` knihovny – seznam
`LICENSE_FILES` v `ap_relay/downloads.py` a stejný v `build-windows-client.ps1`; chybějící
soubor = chyba stavby). `apchat` je bez SSH: libssh v něm
není a na Linuxu potřebuje ze systému jen glibc (stavba to ověří a pustí `apchat status`
s prázdným profilem); ve Windows je to samostatný `apchat.exe` (statický CRT, žádná `apchat.dll`
vedle), dvojklik otevře okno.

* **Linux x86_64** přeloží obraz sám ve stage 1 nad stejným commitem knihovny jako jádro, ale ve
  **druhé složce sestavení** (`build-client/` z `apssh/` repozitáře aplikací, SSH zapnuté,
  `-static-libstdc++ -static-libgcc`). Jádro relay (`build/`, `libap.so` z ithaca-lib) SSH
  nemá: knihovna SSH ani PAM nezná (stavba ověří, že `libap.so` na PAM ani libssh nezávisí).
  Za cenu delší stavby (část knihovny se překládá dvakrát) zůstává obraz relay menší a bez PAM. Stavba ověří, že program
  potřebuje ze systému jen glibc a `libpam.so.0` (PAM ověřuje heslo účtu u `exec`; ve stavbě je
  `libpam0g-dev`), zjistí nejvyšší potřebnou verzi glibc, pustí `apssh status` s prázdným profilem
  a ověří, že `apssh exec` se nehlásí „sestaven bez SSH“. Stage 1 je `python:3.12-slim` (Debian),
  ne Rocky – verzi glibc proto stránka uvádí podle skutečně sestaveného programu.
* **Windows x86_64** obraz přeložit neumí; převezme ho z `relay/dist/`, kam ho uloží
  `deploy/build-windows-client.ps1` (zdroje stáhne z commitů `ITHACA_LIB_COMMIT` a `APPS_COMMIT`
  v Containerfile do `%TEMP%`, MSVC se statickým CRT i pro libssh, `dumpbin` u obou programů ověří,
  že nepotřebují VCRUNTIME / MSVCP / UCRT ani žádnou DLL mimo systém, `apssh.exe status`
  a `apchat.exe status` s prázdným profilem a `exec` bez hlášky „sestaven bez SSH“).
  **Soubor z jiného commitu knihovny nebo aplikací stavba obrazu odmítne.** Bez něj stránka nabídne
  jen Linux.

**Důvěra:** relay je nedůvěryhodný (zákon 2) – může podvrhnout program i stránku zároveň.
SHA-256 na téže stránce chrání jen proti poškození při přenosu, ne proti podvrhu. Ověření musí
stát na zdroji mimo relay: dnes vlastní sestavení ze zdrojů, později podpis vydavatele klíčem,
který na serveru neleží (TODO níže, `docs/spec/design.md`, „Distribuce programu přes relay“).

### Vydání nové verze

1. V `deploy/Containerfile.ap-relay` změnit `ARG ITHACA_LIB_COMMIT=` na nový commit
   `ithaca-lib` (pushnutý; stejný jako podmodul `deps/ithaca-lib`) a `ARG APPS_COMMIT=` na
   pushnutý commit repozitáře aplikací `apssh`, jehož podmodul ukazuje na ten commit knihovny; projít testy relay.
2. Na Windows: `relay\deploy\build-windows-client.ps1` – uloží do `relay\dist\`
   `apssh-<verze>-<commit7>-windows-x86_64.zip` (apssh.exe + apchat.exe) a
   `apssh-windows-x86_64.json` (commity, SHA-256) a vypíše SHA-256.
3. Přenést `relay/dist/` (oba soubory) do `relay/dist/` pracovní kopie na **stavebním stroji**
   (např. `scp`), spolu se změněným Containerfile (git pull).
4. Na stavebním stroji (ne na malém cílovém serveru – jádro se překládá): `deploy/container-build-ap-relay.sh`, pak `podman image prune`;
   obraz přenést na server `podman save` / `podman load` **každý zvlášť** (jeden archiv se dvěma obrazy dal stejné ID) a porovnat `podman images`.
   Výpis stavby ukáže soubory ke stažení a jejich SHA-256 – porovnat se SHA-256 z kroku 2.
5. Nový obraz jednou spustit ručně (`podman run --rm --userns keep-id:uid=1000,gid=1000 --entrypoint /bin/true localhost/ap-relay:latest`), jinak jednotka s `RestrictSUIDSGID` selže na kopii vrstvy.
6. Restart: `sudo systemctl restart ap-relay@1` (nebo ručně `podman stop ap-relay-1` a
   `ap-relay-container --node 1`); kontrola `curl -s https://<relay>/ | grep sha256`
   a stažení souboru.

### CI (jen návrh, nic není zavedené)

GitHub Actions v repu `apssh`, spuštění ručně nebo tagem: matice `windows-latest` (MSVC, statický
CRT, `dumpbin`), `ubuntu` v kontejneru se starší glibc (např. `manylinux_2_28` → širší
použitelnost) a `macos-latest` (arm64 + x86_64, `MACOSX_DEPLOYMENT_TARGET`). Každá úloha sestaví
`apssh` a `apchat` z commitů `APPS_COMMIT` a `ITHACA_LIB_COMMIT`, pustí `status` s prázdným profilem a uloží balík +
JSON (commit, SHA-256) jako artefakt / koncept vydání. Obraz relay by si pak soubory stáhl
z vydání a ověřil commit i SHA-256 (podpis z kroku TODO 1 – soukromý klíč v CI nesmí být,
podepisuje vydavatel u sebe). Výhoda: soubor nevzniká na jednom stroji vývojáře; nevýhoda: GitHub
a runnery se stávají součástí řetězu důvěry.

### TODO / co ještě chybí (plán, nic z toho dnes neplatí)

1. **Podpis sestavených souborů:** soukromý klíč drží vydavatel na svém počítači (ne na serveru, ne
   v DNS), chráněný heslem; soubor s podpisem vedle stažení; ověření `ssh-keygen -Y verify` (je ve
   Windows 10+ i v Linuxu).
2. **Veřejný klíč v DNS** jako záznam TXT domény (zástupně `_apssh.example.org`); DNS spravuje někdo
   jiný než relay. Ověřuje člověk nástrojem systému, ne stažený program; postup ověření musí být
   i v dokumentaci na GitHubu (stránku relay může útočník upravit). Nainstalovaný apssh bude mít
   klíč zabudovaný, DNS jen pro první instalaci a výměnu klíče.
3. **DNSSEC** domény – dnes bez něj, odpověď DNS lze cestou podvrhnout.
4. **Otisk klíče služby relay v DNS**, aby šel porovnat před prvním připnutím.
5. **Sestavení pro macOS a automatické sestavování (CI)** – viz návrh výše.
6. **Instalátory a podpis kódu systémem** (M1e).
7. **Podpis obrazu kontejneru a jeho ověření při startu.**
8. **Záznam ID obrazu a manifestu stažení** při každém vydání.
9. **Reprodukovatelné sestavení** (stejné zdroje → bajtově stejný program).

## Integrita kontejneru

**Co je zajištěné:**

* Knihovna (jádro protokolu i programy ke stažení) je připnutá **commitem** (`ITHACA_LIB_COMMIT`),
  zdroje obou programů commitem repozitáře aplikací (`APPS_COMMIT`, jeho podmodul musí ukazovat na
  `ITHACA_LIB_COMMIT`); stavba ověří, že stažené stromy mají právě ty commity.
* Základní obrazy jsou připnuté **digestem** (`python:3.12-slim@sha256:…`, `redis:7.4-alpine@sha256:…`;
  tag vedle jen pro čitelnost).
* Závislosti Pythonu se instalují jen ze **zamčeného seznamu s kontrolními součty**
  (`requirements.lock`, `pip install --require-hashes --only-binary=:all:`) – jiný soubor, než je
  v seznamu, pip odmítne; nic se nepřekládá ze zdrojů. Relay sám se neinstaluje (žádný build
  backend ze sítě), běží z `/app`.
* Sestavení pro Windows z jiného commitu nebo s jiným SHA-256, než uvádí jeho JSON, stavba odmítne.
* Obraz se **staví na serveru** pod účtem služby a nestahuje se z registru.
* Běh: kořen jen pro čtení, `--cap-drop ALL`, `no-new-privileges`, uživatel uid 1000 (ne root),
  bez setuid/setgid souborů.

**Co zajištěné není:**

* Balíčky **apt** ve stage 1 (překladač, binutils, git, cmake) připnuté nejsou – do výsledného
  obrazu nejdou, ale ovlivňují, co se přeloží (jádro i program ke stažení).
* Commit gitu je **SHA-1**; připnutí commitem je tak silné jako SHA-1 a důvěra v repozitář.
* Obraz **není podepsaný** a při startu se neověřuje; správce hostitele nebo účet služby ho může
  vyměnit (stejně jako soubory v `dist/` před stavbou).

Proto platí **zákon 2: relay je nedůvěryhodný** – ochrana dat stojí na koncových zařízeních
(klíče zařízení, podepsaný seznam, šifra od konce ke konci), ne na integritě serveru. Integrita
obrazu chrání provoz a dostupnost, ne důvěrnost.

**Obnova `requirements.lock`** (po změně závislostí v `pyproject.toml` nebo kvůli opravám), z `relay/`
nástrojem [uv](https://github.com/astral-sh/uv) v libovolném prostředí mimo repozitář:

```
uv pip compile pyproject.toml --generate-hashes --python-version 3.12 \
    --python-platform x86_64-manylinux_2_28 --no-header -o requirements.lock
```

Pak vrátit tři řádky hlavičky (komentář nahoře), projít testy a sestavit obraz. Kontrola součtů
bez stavby: `pip download --no-deps --require-hashes --only-binary=:all: --platform
manylinux_2_28_x86_64 --python-version 3.12 -r requirements.lock -d <dočasná složka>`.

**Nový digest základního obrazu:** `podman pull docker.io/library/python:3.12-slim` a
`podman image inspect --format '{{.Digest}}' docker.io/library/python:3.12-slim`; digest zapsat do
obou `FROM` v `Containerfile.ap-relay` (Redis obdobně).

## Co chybí do provozu

* Celý průběh proti živému relay (registrace s e-mailem, přidání zařízení, datová noha přes
  nginx) – nástroj je připravený (`tools/live/ap_live.py`), ověřený jen proti relay
  puštěnému místně. Na zkušebním serveru je zatím ověřené `compat` a `hello`.
* Ověření proti skutečnému Redisu pod zátěží (ACL, WATCH/MULTI, streamy) a SMTP – testy
  běží proti fakeredis a zachytávanému e-mailu.
* Víc uzlů (M4): doručení zpráv a párování nohou mezi uzly (pub/sub), dnes
  jen místní rejstřík.
* Zálohy Redisu a jejich obnova.
* Zátěžové testy přelévání nohou a limitů spojení na adresu.

## STUN pro prostup NATem

Relay odpovídá na UDP 3478 na dotaz STUN (RFC 8489, jen Binding) adresou odesílatele (`ap_relay/stun.py`,
`stun.listen`, `""` = vypnuto). Spouštěcí skript port zveřejňuje na `0.0.0.0` (`AP_RELAY_STUN_PUBLISH`,
prázdné = nezveřejnit) – to je odchylka od publikace jen na `127.0.0.1`; hostitel musí port povolit ve firewallu.
