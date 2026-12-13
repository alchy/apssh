# apssh-relay

Nedůvěryhodný prostředník apssh: drží řídicí spojení zařízení, vede registraci
(R1, R3) a přidání zařízení (R2), páruje datové nohy a přelévá jejich bajty.
Relay **nic nepodepisuje, o adrese zařízení nerozhoduje a obsah nevidí** (zákon 2).
Veškerá logika protokolu je v jádru knihovny ithaca-lib (`apssh.server.ControlServer`,
jedno na řídicí spojení): obal Noise NK, kodek, stavy spojení, kontrola zpráv,
pravidla seznamu zařízení, tabulka oprávnění a kodér událostí logu. Jádro vydává
**příkazy** (`apssh.server.COMMANDS`) a relay na každý vrátí výsledek
(`apssh.server.result`). Relay sám dělá jen to, co potřebuje Redis, síť nebo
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
| `apssh_relay/core.py` | Jediné místo, které importuje `apssh`: načtení jádra (`create_relay_core`), `result`, kodér událostí, `describe_device_list`; bez balíčku jasná chyba. |
| `apssh_relay/config.py` | Konfigurace `conf.d/*.json` (plochá, A2) a tajemství **jen** z proměnných prostředí. |
| `apssh_relay/keys.py` | Všechny klíče Redisu (popis v `docs/redis-keys.md`). |
| `apssh_relay/store.py` | Operace nad Redisem: realmy a sloty, účty, seznamy, záznamy registrace a párování, relace, přítomnost. |
| `apssh_relay/secret_box.py` | AES-256-GCM pro tajemství TOTP (AAD = vlastník). |
| `apssh_relay/totp.py` | TOTP (okno ±1, anti-replay po krocích), QR jako SVG/text. |
| `apssh_relay/limits.py` | Limity (pevné okno), blok po 3 chybných kódech (15 min). |
| `apssh_relay/addresses.py` | Hlavička proxy, normalizace adres, IPv6 po /64. |
| `apssh_relay/events.py` | Provozní log a audit: řádky z `take_log()` jádra i vlastní události relay (kodér jádra, katalog `apssh-log-events.md`). |
| `apssh_relay/mailer.py` | SMTP (STARTTLS, přihlášení) a texty e-mailů CS+EN. |
| `apssh_relay/context.py` | Společné závislosti, meze protokolu, místní rejstřík spojení. |
| `apssh_relay/control.py` | Řídicí WebSocket nad `ControlServer`: bajty, časovač (`next_wake_ms` / `tick`), tabulka vyřizovačů příkazů, fronta doručení od jiných spojení, úklid po konci. |
| `apssh_relay/hello.py` | Příkazy `lookup_device`, `store_device_list`, `session_ready`, `refresh_presence`. |
| `apssh_relay/registration.py` | R1/R3: `start_registration`, `verify_registration_code`, `create_account`, `cancel_registration`; e-mailová upozornění. |
| `apssh_relay/registration_page.py` | Stránka `/reg/<token>`: GET jen ukáže, POST potvrdí; QR nebo „stávající autentikátor“. |
| `apssh_relay/device_add.py` | R2: `start_device_add`, `verify_device_add_code`, `approve_device_add`, `reject_device_add`; rozeslání počítačům, e-mail „nové zařízení“. |
| `apssh_relay/connect.py` | `open_session` → `incoming_session`, dva jednorázové tokeny nohy. |
| `apssh_relay/leg.py` | Datová noha: token, spárování do 30 s (do té doby drží nejvýš 4 KiB, víc = kód 1009), přelévání se zpětným tlakem, 4001/4002, bajty a důvod konce (`peer` / `network` / `protocol_error` / `pair_timeout`) v auditu `session_close`. |
| `apssh_relay/expiry.py` | Vypršení registrací a párování (sweeper) – oznámí zařízení i počítačům, které žádost dostaly. |
| `apssh_relay/broadcast.py` | `device_list_update` a `devices_status` zařízením účtu. |
| `apssh_relay/public_api.py` | `GET /apssh/v1/compat`, `/apssh/v1/realms`, `/healthz`; strážce `X-Apssh-Proxy`. |
| `apssh_relay/admin_accounts.py`, `admin_console.py` | Správce `relay-admin` (dva po sobě jdoucí kódy) a konzole: audit, provozní log, sloty a zámek. |
| `apssh_relay/pages.py`, `templates/`, `translations/` | Stránky (Jinja2, autoescape), CS/EN. |
| `apssh_relay/app.py`, `__main__.py` | Složení aplikací a CLI `serve` / `admin-create`. |
| `tests/` | pytest proti skutečnému jádru: zařízení = `apssh.core.ControlClient` přes skutečný WebSocket, relace = dvě `apssh.core.DeviceSession` přes datovou nohu relay; fakeredis, falešné hodiny, zachytávaný e-mail. `test_live_tool.py` pustí relay na `127.0.0.1` se skutečnými hodinami a projde nástroj živé zkoušky `tools/live/apssh_live.py`. |
| `deploy/` | Obrazy, wrappery, systemd, nginx, instalace. |
| `layers.json` | Vrstvy pro `codemap.py --lint` (komponenty `relay`, `relay_tests`, `relay_deploy`). |

## Konfigurace

`conf.d/*.json` se slučují podle jména souboru; klíč smí být jen v jednom
souboru, neznámý klíč nebo špatný typ = start selže. Ukázka:
`deploy/conf.d/10-relay.json`. Hlavní klíče: `node`, `public_host`, `listen`,
`console.listen`, `console.secure_cookie`, `console.session_minutes`,
`minimum_client_version`, `redis.socket` / `redis.url`, `redis.username`,
`smtp.*`, `log.level`, `log.stream_lines`, `audit.retention_days`,
`admin.realm`, `admin.name`, `realm.<jméno>.slots_total`, `realm.<jméno>.locked`.

**Realm správce musí být mezi realmy.** `admin.realm` (výchozí `apssh`, v něm účet konzole
`relay-admin`) musí mít vlastní `realm.<jméno>.*`, jinak start skončí hláškou
„admin.realm … není mezi realmy“. Ukázka proto `admin.realm` uvádí výslovně vedle
`realm.apssh.*`; realm `apssh` zároveň slouží uživatelům. Další uživatelský realm patří do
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
| `APSSH_RELAY_SERVICE_KEY` | soukromý klíč služby X25519, base64 32 B |
| `APSSH_RELAY_TOTP_KEY` | klíč AES-256-GCM pro tajemství TOTP, base64 32 B |
| `APSSH_RELAY_SMTP_PASSWORD` | heslo SMTP |
| `APSSH_RELAY_PROXY_SECRET` | hodnota hlavičky `X-Apssh-Proxy`, kterou nastavuje nginx |
| `APSSH_RELAY_REDIS_PASSWORD` | heslo uživatele `apssh-relay` v Redisu |

## Testy

Testy potřebují skutečné jádro: balíček `../deps/ithaca-lib/python/apssh`
(pytest ho najde sám přes `pythonpath`) a sdílenou knihovnu `apssh`
(`deps/ithaca-lib/build*/apssh/` nebo cesta v `APSSH_LIBRARY`). Knihovnu postaví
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
python -m apssh_relay serve --conf /etc/apssh-relay/conf.d
python -m apssh_relay admin-create --conf /etc/apssh-relay/conf.d     # jednou, ukáže QR
```

Provoz v kontejnerech: `deploy/container-install-apssh-relay.sh` (pak kroky,
které vypíše). Na testovacím serveru běží relay i Redis pod jedním účtem
`apssh-relay`, Redis jen na unixovém soketu v `~/ipc/`, relay na
`127.0.0.1:23101`, konzole na `127.0.0.1:23100` (jen SSH tunel).

## Provoz

Zkušenosti z prvního nasazení na zkušební server (Rocky Linux 10, rootless podman 6, účet
služby `apssh-relay`, před relay nginx s TLS). Jméno serveru ani adresy sem nepatří –
v příkladech je `<relay>`.

### Obrazy

Staví se napoprvé pod účtem služby z kořene `relay/` (obraz relay v první fázi přeloží
`libapssh.so` z `ithaca-lib`, proto trvá déle):

```
deploy/container-build-apssh-redis.sh
deploy/container-build-apssh-relay.sh
podman image prune          # mezistupeň sestavení relay (~650 MB) už není potřeba
```

Výsledný obraz relay má asi 177 MB. Každé nové sestavení nechá nový nepojmenovaný
mezistupeň – `podman image prune` patří za každé sestavení.

### Tajemství

Generují se **přímo na serveru** do souborů `0600` (nikdy přes schránku, chat ani git).
Heslo Redisu je ve **dvou souborech se stejnou hodnotou**: `apssh-relay.env` pro relay,
`apssh-redis.env` pro vstupní skript Redisu, který z něj zapíše ACL do tmpfs. Pod účtem služby:

```sh
umask 077
cd ~/secrets
REDIS_PASSWORD=$(head -c 32 /dev/urandom | base64)
{
  echo "APSSH_RELAY_SERVICE_KEY=$(head -c 32 /dev/urandom | base64)"
  echo "APSSH_RELAY_TOTP_KEY=$(head -c 32 /dev/urandom | base64)"
  echo "APSSH_RELAY_SMTP_PASSWORD="
  echo "APSSH_RELAY_PROXY_SECRET=$(head -c 32 /dev/urandom | base64)"
  echo "APSSH_RELAY_REDIS_PASSWORD=$REDIS_PASSWORD"
} > apssh-relay.env
echo "APSSH_RELAY_REDIS_PASSWORD=$REDIS_PASSWORD" > apssh-redis.env
unset REDIS_PASSWORD
chmod 0600 apssh-relay.env apssh-redis.env
```

Heslo SMTP doplní správce ručně editorem na serveru. Hodnotu `APSSH_RELAY_PROXY_SECRET`
musí znát i nginx (hlavička `X-Apssh-Proxy` v `deploy/nginx-apssh-relay.conf`); soubor nginx
s ní má být čitelný jen pro root. Klíč služby se po registraci prvních zařízení nemění
(zařízení si ho pamatují); klíč TOTP se nemění vůbec (bez něj nejdou přečíst tajemství TOTP
v Redisu).

### Redis a tmpfs

Rootless podman u `--tmpfs` nezná volby `uid=` / `gid=`; tmpfs `/run/apssh-redis` (ACL
soubor s heslem) má proto `mode=1777` a vstupní skript zakládá soubor s `umask 077`
(`deploy/apssh-redis-container`, `deploy/redis-entrypoint.sh`).

### Start: systemd, nebo ručně

Wrappery spouštějí kontejnery s `--rm` (vždy čistý kontejner z obrazu). **Po restartu stroje
proto bez systemd nic nenaběhne.** Dvě cesty:

1. **Jednotky systemd** – trvalý provoz, instalace vyžaduje správce:
   `sudo deploy/container-install-apssh-relay.sh` zapíše jednotky `apssh-redis.service`
   a `apssh-relay@.service` (UID a domov účtu dosadí), pak
   `sudo systemctl enable --now apssh-redis apssh-relay@1`. Start při bootu, restart při
   chybě po 5 s, `podman rm -f` po zastavení.
2. **Ručně pod účtem služby** – bez práv správce (např. než správce jednotky nainstaluje).
   Účet má linger, takže kontejnery běží i po odhlášení, ale jen do restartu stroje:

   ```sh
   export XDG_RUNTIME_DIR=/run/user/$(id -u)
   apssh-redis-container            # bez --foreground běží na pozadí
   apssh-relay-container --node 1
   podman ps                        # oba kontejnery „healthy“ do ~30 s
   ```

   Zastavení: `podman stop apssh-relay-1 apssh-redis`. Po restartu stroje znovu ručně.

### Kontrola zvenku

```sh
curl -s 'https://<relay>/healthz'
curl -s 'https://<relay>/apssh/v1/compat?client_version=0.1.0'
#  {"compatible": true, "relay_version": "0.1.0", "minimum_client_version": "0.1.0", "service_key": "…"}
curl -si 'https://<relay>/apssh/v1/compat'
#  HTTP 400 {"error":"invalid"} – bez client_version (nebo s neplatnou verzí) je to správně
curl -s 'https://<relay>/apssh/v1/realms'
```

Řídicí spojení a `hello` nového zařízení: `tools/live/hello_probe.py <relay>`. Celý průběh
(registrace, přidání zařízení, spojení s přenosem dat, stav): `tools/live/apssh_live.py`,
postup v `tools/live/README.md` (potřebuje funkční poštu relay).

## Co chybí do provozu

* Celý průběh proti živému relay (registrace s e-mailem, přidání zařízení, datová noha přes
  nginx) – nástroj je připravený (`tools/live/apssh_live.py`), ověřený jen proti relay
  puštěnému místně. Na zkušebním serveru je zatím ověřené `compat` a `hello`.
* Jednotky systemd na zkušebním serveru (instalace vyžaduje správce).
* Ověření proti skutečnému Redisu pod zátěží (ACL, WATCH/MULTI, streamy) a SMTP – testy
  běží proti fakeredis a zachytávanému e-mailu.
* Víc uzlů (M4): doručení zpráv a párování nohou mezi uzly (pub/sub), dnes
  jen místní rejstřík.
* Zálohy Redisu a jejich obnova; pin obrazu Redisu digestem.
* Zátěžové testy přelévání nohou a limitů spojení na adresu.
