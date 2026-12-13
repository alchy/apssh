# Živá zkouška proti běžícímu relay

Skripty, které proti **běžícímu** `apssh-relay` projdou kus průběhu skutečnými automaty knihovny
(`apssh.core.ControlClient`, `apssh.core.DeviceSession`). Logika protokolu ve skriptech není –
jen nosí bajty přes WebSocket (`aiohttp`) a vypisují události a řádky logu automatů.

Jméno relay, e-mail ani adresy do repozitáře nepatří: zadávají se na příkazové řádce nebo
v proměnných prostředí. Níže je relay `<relay>` a e-mail `<e-mail>`.

| Skript | Co dělá |
|---|---|
| `hello_probe.py <relay> [realm]` | nové jednorázové zařízení: `compat`, handshake obalu relay, `hello`; nic neukládá |
| `apssh_live.py` | celý průběh se dvěma zařízeními na jednom stroji, po krocích (níže) |
| `live_device.py` | společná část: profil na disku, řídicí spojení, relace přes datovou nohu |

## Co je potřeba

- Relay s **funkční poštou** (SMTP v `conf.d`, heslo v `apssh-relay.env`) – registrace a přidání
  zařízení posílají e-mail.
- Telefon s autentikátorem TOTP (registrace ukáže QR na stránce z odkazu v e-mailu).
- Python 3.12+, `aiohttp`, `cffi` a balíček `apssh` z knihovny: `deps/ithaca-lib/python`
  na `PYTHONPATH` a přeložená sdílená knihovna (`deps/ithaca-lib/build*/apssh/`, jinak cesta
  v `APSSH_LIBRARY`). Stačí venv relay (`relay/README.md`, oddíl Testy).
- Dvě **prázdné složky mimo repozitář** pro profily zařízení A a B. Skript složku uvnitř
  repozitáře odmítne.

## Kde leží stav

Každý profil je složka se souborem `device.json`: klíče zařízení
(`DeviceKeys.serialize_for_tests` – jen pro zkoušky, klíč není v čipu), údaje zařízení, realm,
klíč služby relay (při prvním použití se uloží, později se jen porovná) a účet (`user_id`,
veřejný klíč uživatele, podepsaný seznam zařízení, obalený uživatelský klíč). Soubor obsahuje
soukromé klíče: na Linuxu/macOS má práva `0600`; po zkoušce složky smažte.

## Postup krok za krokem

Spouští se z kořene repozitáře; společné nastavení (PowerShell: `$env:…`):

```sh
export PYTHONPATH=deps/ithaca-lib/python
export APSSH_LIVE_RELAY=<relay>          # nebo --relay <relay> u každého kroku
export APSSH_LIVE_EMAIL=<e-mail>         # nebo --email <e-mail>
A=~/apssh-zkouska/a                      # složky mimo repozitář
B=~/apssh-zkouska/b
```

**1. Registrace zařízení A**

```sh
python tools/live/apssh_live.py register --profile $A
```

Skript vypíše `registration_created`, pak vyzve: *otevři odkaz z e-mailu, potvrď registraci
a QR kód naskenuj do autentikátoru*. Po potvrzení na stránce přijde
`registration_email_confirmed` a skript se zeptá na **kód z autentikátoru** (klávesnice).
Automat pak založí uživatelský klíč a seznam zařízení (`account_init`) a ohlásí
`registration_completed`; účet se uloží do profilu A.

**2. Přidání zařízení B (schválí A)**

```sh
python tools/live/apssh_live.py device-add --profile $B --approver $A
```

B pošle žádost, skript se zeptá na **kód z autentikátoru** (další okno 30 s – relay stejný kód
podruhé nepřijme). Pak vypíše **párovací kód** na B i na A (4 řádky po 4 skupinách) a zeptá
se, zda souhlasí. Po `a` B potvrdí kód, A přidání schválí (podepíše seznam verze 2) a B ohlásí
`device_add_completed`. Odpověď `n` přidání odmítne.

**3. Spojení A → B a přenos dat**

```sh
python tools/live/apssh_live.py connect --caller $A --target $B --size 16M
```

`connect` na A, `incoming_session` na B, obě zařízení otevřou datovou nohu
(`/apssh/v1/leg/<uzel>`) a relaci `DeviceSession` (token, handshake apssh obalu, ověření
protějšku podle seznamu). Pak jde `--size` bajtů každým směrem současně; skript vypíše
dobu a propustnost každého směru, shodu obsahu (SHA-256) a bajty na drátě. Nakonec A relaci
řádně zavře zavíracím rámcem a B musí ohlásit `session_closed reason=peer clean=True`.

**4. Stav**

```sh
python tools/live/apssh_live.py status $A $B
```

`hello` obou zařízení, stav automatu, obsah podepsaného seznamu a `devices_status` od relay.

Každý krok vypisuje `udalost:` (události automatu), `log:` (řádky logu automatu z katalogu)
a u relace `relace:` / `log relace:`. Tokeny nohy se nevypisují (`<skryto>`).

## Ověření bez internetu

`relay/tests/test_live_tool.py` pustí relay na `127.0.0.1` (fakeredis, zachytávaný e-mail,
skutečné hodiny) a projde kroky 1–4; „člověka“ nahrazuje funkce, která otevře odkaz
z e-mailu, vezme tajemství TOTP ze stránky a spočítá kódy. Bez nginx musí hlavičku proxy
poslat skript sám: `--proxy-secret` (`APSSH_LIVE_PROXY_SECRET`) – **jen pro místní relay**,
proti živému relay ji nastavuje nginx.
