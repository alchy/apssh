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
| `apssh_relay/leg.py` | Datová noha: token, spárování do 30 s, přelévání se zpětným tlakem, 4001/4002, bajty po směrech. |
| `apssh_relay/expiry.py` | Vypršení registrací a párování (sweeper) – oznámí zařízení i počítačům, které žádost dostaly. |
| `apssh_relay/broadcast.py` | `device_list_update` a `devices_status` zařízením účtu. |
| `apssh_relay/public_api.py` | `GET /apssh/v1/compat`, `/apssh/v1/realms`, `/healthz`; strážce `X-Apssh-Proxy`. |
| `apssh_relay/admin_accounts.py`, `admin_console.py` | Správce `relay-admin` (dva po sobě jdoucí kódy) a konzole: audit, provozní log, sloty a zámek. |
| `apssh_relay/pages.py`, `templates/`, `translations/` | Stránky (Jinja2, autoescape), CS/EN. |
| `apssh_relay/app.py`, `__main__.py` | Složení aplikací a CLI `serve` / `admin-create`. |
| `tests/` | pytest proti skutečnému jádru: zařízení = `apssh.core.ControlClient` přes skutečný WebSocket; fakeredis, falešné hodiny, zachytávaný e-mail. |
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

## Co chybí do provozu

* Ověřit obraz (`deploy/Containerfile.apssh-relay`, dvě fáze: překlad
  `libapssh.so` z ithaca-lib na daném commitu, pak relay) na serveru.
* Ověření proti skutečnému Redisu (ACL, WATCH/MULTI, streamy), SMTP, nginx a
  kontejnerům – zatím jen fakeredis a zachytávaný e-mail.
* Víc uzlů (M4): doručení zpráv a párování nohou mezi uzly (pub/sub), dnes
  jen místní rejstřík.
* Zálohy Redisu a jejich obnova; pin obrazu Redisu digestem.
* Zátěžové testy přelévání nohou a limitů spojení na adresu.
