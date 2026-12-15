# apssh – návrh (platný stav)

**apssh = Autumn Partials SSH.** Tento soubor je **zadání pro stavbu** – jen platný stav. Co je
záměrně odložené, je v [deferred.md](deferred.md); starší verze jen v historii gitu. Přehledová stránka v obrázcích je [`docs/architektura.html`](../architektura.html),
katalog zpráv je v `ithaca-lib` (`deps/ithaca-lib/docs/protocols/ap-messages.md`); část A (vrstva sítě) také tam.

Stav: 2026-12-13. Část A (protokol) je v `ithaca-lib`; tady část S (server `ap-relay`), B (aplikace), C (chat), D (realizace), E (hrozby).

## 0. Zákony (zadání – nemění se)

Technická specifikace níže i v `ithaca-lib` se smí **libovolně přepracovat**, pokud drží tyto
zákony. Každý návrh a každý krok stavby se proti nim kontroluje.

1. **Spojit dvě zařízení** – odkudkoli.
2. **Prostředníkovi nevěříme.** Relay je vždy nedůvěryhodný; důvěru nenese nic, co vymáhá
   nebo podepisuje jen on.
3. **Tři kanály, každý se svou úlohou:**
   - **kanál k prostředníkovi** (obal relay) – jen brána ke službě;
   - **náš kanál mezi zařízeními** (ap obal) – **důvěra mezi zařízeními**, prokázání identity
     zařízení;
   - **kanál SSH chráněný heslem** – účet (člověk) na cíli.
4. **Silná kryptografie**, obtížně napadnutelné.
5. **TOTP při párování k relay** (registrace, přidání zařízení).
6. **Prokázání identity zařízení** (klíč v čipu).
7. **Provoz přes běžné HTTP/S** a **použitelnost v sítích s proxy** – na drátě skutečné HTTPS /
   WebSocket na 443, nic, co by běžná síť nebo firemní proxy nepustila.
8. **Jednoduše použitelná knihovna, i pro Python** – protokol je knihovna s malým, srozumitelným
   API; Python je rovnocenný jazyk, ne doplněk.
9. **Deterministické logování** – stejná událost dá vždy stejný záznam: pevná jména událostí
   a polí, pevné pořadí, žádný volný text, který se mění; z logu jde přesně složit, co se stalo,
   a testy ho umějí porovnat. Nikdy tajemství.

## 0.1 Dvě nezávislé vrstvy

```
 ┌─────────────────────────────────────────────────────────────────────────────┐
 │ VRSTVA B – APLIKACE                                                          │
 │   apssh (vzdálený přístup: shell, plocha, zvuk, schránka, disky)              │
 │   další aplikace nad stejným protokolem – např. chat (referenční příklad)     │
 ├────────────────────────────── API protokolu ap ─────────────────────────────┤
 │ VRSTVA A – PROTOKOL ap (framework v ithaca-lib; dříve „apssh protokol“)      │
 │   služba a registrace · identita · zařízení a kontakty · žádosti a schválení  │
 │   (2FA) · spojení a kanály (SSH) · zprávy přes schránku · sdílená tajemství   │
 │   · transport (napřímo, 443, proxy) · šifrování od konce ke konci             │
 ├─────────────────────────────────────────────────────────────────────────────┤
 │ ithaca-lib: net · crypto · tunnel · … · OS a HW (macOS, Windows; iOS, Android později) │
 └─────────────────────────────────────────────────────────────────────────────┘
```

- **Vrstva A – protokol ap** je obecný framework pro bezpečnou komunikaci mezi zařízeními
  registrovanými u služby: identita, registrace, párování, 2FA, spojení, kanály, zprávy. Je celý
  v `ithaca-lib` (klient i server) a aplikacím se ukazuje **jen přes API** (kap. A8, vrstva L6).
- **Vrstva B – aplikace** používají jen API. Aplikace **apssh** pro Mac a PC obsahuje dva moduly:
  **vzdálený přístup** (shell, plocha, disky – jen vlastní zařízení) a **vestavěný chat** (vlastní
  zařízení a přátelé – kontakty); chat si uživatel zapne, nebo ne, a zvolí, jak „svítí“ (část C).
  Chatová aplikace pro telefony přijde později nad stejným API.
- Zhruba podle OSI: vrstva A = relační a prezentační vrstva (identita, relace, šifrování, kanály)
  nad transportem; vrstva B = aplikační vrstva.

---

# Část A – protokol ap (vrstva sítě, kryptografie, API) → `ithaca-lib`

Celá část A (L0–L6, řezy R1–R8, matice, komponenty knihovny) je v repu `ithaca-lib`:
**[`deps/ithaca-lib/docs/ap/design.md`](https://github.com/alchy/ithaca-lib/blob/main/docs/ap/design.md)** (submodul `deps/ithaca-lib`; změny se
commitují do upstreamu `ithaca-lib`). Katalog zpráv: `deps/ithaca-lib/docs/protocols/ap-messages.md`.
Odkazy „A1“–„A11“ a řezy „R1“–„R8“ v tomto souboru míří tam.

---

# Část S – server `ap-relay` (serverová role L5, implementace)

Protokol služby (realmy, registrace, 2FA, limity, známé adresy, datová noha) popisuje A7
v `ithaca-lib`; tady je, jak ho staví a provozuje `ap-relay`.

**Relay je Python a protokol volá přes kompilovaná rozhraní `ithaca-lib`** (Python balíček
`ithaca.ap`, modul `ap.server`, A8.5 v `ithaca-lib`) – žádná logika protokolu v něm není napsaná
podruhé.

- **access-manager je základ ap-relay:** kód access-manageru
  ([alchy/access-manager](https://github.com/alchy/access-manager)) se převezme jako **předloha
  a rozšíří** o funkce relay; samostatný kontejner access-manager pro apssh odpadá. Relay tak sám
  drží uživatele `u_…`, tajemství TOTP (zakládání, ověření, anti-replay, omezování pokusů, platnost
  párovacího QR), auditní stopu a provozní log a webovou konzoli správce (přihlášení dvěma kódy) –
  vše podle zvyklostí access-manageru. **Jazyk:** Python (z access-manageru); jádro protokolu
  volá z `ithaca-lib` přes Python vazby. **Úložiště:** vše v **Redisu** – i účty a tajemství TOTP
  (souborové úložiště access-manageru se nepřebírá). **Tajemství TOTP jsou v Redisu šifrovaná**
  (AES-256-GCM, klíč z env souboru relay, AAD = `user_id`) – výpis Redisu ani záloha sama nestačí.
- **Registrační stránka a e-mail:** stránky `/reg` generuje relay (QR knihovnou v Pythonu, jazyk
  CS/EN podle `Accept-Language`); e-mail posílá relay přes SMTP z konfigurace (host, STARTTLS,
  přihlášení, odesílatel). Chyba odeslání → auditní událost `email_failed`; `register` skončí
  chybou `unavailable` s `retry_after` a zařízení to zkusí znovu (vlastní kód chyby pro neodeslaný
  e-mail formát nemá – `ap-messages.md`, kap. 4).
- **Serverová role – `ap-relay`:** Python na základu access-manageru, jádro protokolu
  z `ithaca-lib` (Linux, kontejner); **MVP: jeden uzel** (`<uzel>` = `1`; cesta `/ap/v1/leg/<uzel>`
  a stav v Redisu zůstávají, aby další uzly nezměnily protokol; směrování mezi uzly přes pub/sub
  se staví až s M4); **bezstavové uzly** za nginx, veškerý stav v **Redisu**
  (jediná databáze): trvalý registr s AOF + RDB
  (`appendfsync always`), dočasné s TTL (přítomnost, umístění řídicích spojení, okna registrace,
  žádosti, limity), schránka (Streams), směrování mezi uzly přes pub/sub (druhá noha spojení na
  uzel prvního s jednorázovým tokenem); **bez clusteru** (transakce přes víc klíčů: slot, účet,
  e-mail, zařízení). **MVP: jedna instance Redisu na hostu** (unixový soket, AOF + RDB, zálohy
  mimo server); **replika + Sentinel** přijdou s během na víc hostech (M4, S21). Media relay
  (UDP) po MVP.
- **nginx:** ukončí TLS; adresu klienta předá v `X-Real-IP` (`$remote_addr`, jeden skok) spolu
  s tajnou hlavičkou `X-Ap-Proxy`; relay adrese věří **jen s platnou tajnou hlavičkou**, jinak
  požadavek odmítne (v kontejneru s `pasta` vypadá každý místní klient jako adresa hostu, podle
  adresy se nginx poznat nedá). Datovou nohu směruje podle `<uzel>` v cestě na uzel, který drží
  první nohu.
- **Provoz Redisu:**
  - **zálohy mimo server:** snímky RDB každou hodinu, 30 dní zpět, **šifrované** (obsahují e-maily
    a veřejné klíče; tajemství jsou i tak jen obalená); pravidelná zkouška obnovy;
  - **paměť:** odhad registr ~ jednotky kB na uživatele, schránka až MB na zařízení (30 dní);
    **strop schránky na zařízení** hlídá kód relay (nejstarší se zahodí s upozorněním
    odesílateli); `maxmemory-policy noeviction` – Redis **nic nevyřazuje** (jinak by zmizely
    limity a blokace), při 80 % paměti alarm správci.
- **Nasazení na cílový host – všechna pravidla `CONTAINER-RULEZ`** (výklad pravidlo po pravidlu
  je v repu workbench, `docs/security.md`; platí všechna, výjimka jen písemně):
  - **Kontejnery a účty (HST-4):** `ap-relay` (uzly, šablona jednotky `ap-relay@<uzel>`,
    jeden obraz) pod účtem `apssh-relay`; `ap-redis` pod účtem `apssh-redis`. Rootless podman,
    nepřekrývající se subuid/subgid (HST-2), linger (HST-3).
    **Písemná výjimka pro zkušební server (M1a):** oba kontejnery běží pod jedním účtem
    `apssh-relay` (druhý účet až s produkčním nasazením); vše ostatní platí.
  - **Obraz (IMG):** základ `python:3.12-slim` (připnutý digestem) – relay i Redis (`redis-server` z balíčků
    distribuce); jádro `ithaca-lib` pro Linux zabalené v obrazu relay; uživatel uid 1000;
    setuid/setgid odstraněné; `HEALTHCHECK` (relay `/healthz`, Redis `PING` přes soket);
    v obrazu žádná konfigurace, data ani tajemství; uvnitř poslouchá na `0.0.0.0`.
  - **Build (BLD):** jako účet služby, `--format docker`, skripty
    `deploy/container-build-ap-relay.sh` a `…-ap-redis.sh`.
  - **Běh (RUN):** každý parametr ve `/usr/local/bin/ap-relay-container` a
    `/usr/local/bin/ap-redis-container` (výchozí → env → přepínač, `--help`); `podman rm -f`
    předem, kontroly před ním; `--userns keep-id`, `--init`, `--rm`, `--stop-timeout 15`;
    `--cap-drop ALL`, `no-new-privileges`; kořen jen pro čtení, `/tmp` tmpfs `noexec,nosuid`;
    datová připojení `nosuid,nodev,noexec`; relay data na disk nezapisuje (vše v Redisu).
  - **Porty (RUN-5):** uzly relay publikované **jen na `127.0.0.1`** – API a WebSocket
    `127.0.0.1:2310<n>` (uzel *n*), konzole správce `127.0.0.1:23100`; Redis **nepublikuje nic**.
  - **Síť (NET):** relay `pasta` **bez** mapování loopbacku hostu – jen internet (SMTP ven);
    Redis `--network none`. Na hostu dovnitř jen **443** (a 80 jen pro ACME a přesměrování).
  - **IPC (IPC):** Redis poslouchá na unixovém soketu `/ipc/redis.sock` (jméno z env, 0660);
    adresář `ipc/` je `2750 apssh-redis:apssh-relay`, v Redisu `:z,nosuid,nodev,noexec`,
    v relay `:ro`; starý soket smazán při startu, odstraněn při SIGTERM; zdravotní kontrola
    přes soket. Přístup k Redisu navíc chrání ACL heslo: vstupní skript kontejneru ho z env
    zapíše do ACL souboru v tmpfs (Redis heslo z env neumí, příkazová řádka je zakázaná, CFG-1).
    Práva soketu mezi dvěma rootless účty (setgid, keep-id) ověří spike S26.
  - **Proxy (PXY):** TLS jen v nginx; `X-Ap-Proxy` nginx **přepisuje** v každé `location`
    (i WebSocket a `/reg`) a nikdy ji neloguje; `X-Forwarded-Proto $scheme`; adresa klienta viz nginx výše;
    vlastní jméno hostu (bez podcesty); bezpečnostní hlavičky na úrovni serveru s `always`, žádné
    `add_header` v `location`; `client_max_body_size 64k` (JSON API; WebSocket se netýká);
    `limit_req` na registraci a přidání zařízení (vedle limitů v Redisu);
    WebSocket: `Upgrade`, `proxy_read_timeout 1h` (řídicí spojení má keepalive).
  - **Logy (LOG):** `--log-driver k8s-file` do `$HOME/logs` účtu; audit v Redis Streams (TTL 30
    dní); případné souborové logy rotují po 10 MiB.
  - **systemd (SVC):** jednotky `0644`; `network-online`, `Requires`/`After user@<uid>`;
    `User`/`Group`, `HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `PATH`; bez
    `NoNewPrivileges`; `RestrictSUIDSGID=yes`, `Delegate=yes`; `--cgroup-manager cgroupfs`;
    restart při chybě po 5 s, `TimeoutStopSec=30`, `ExecStopPost podman rm -f`;
    `SuccessExitStatus=143`.
  - **Tajemství (CFG):** klíč služby, heslo SMTP, tajná hlavička proxy,
    heslo Redisu, klíč pro šifrování TOTP – jen v env souborech `0600` účtu (povinné, bez `-`), do kontejneru **jménem**
    (`--env NAME`); nikdy na příkazové řádce, v obrazu ani v gitu; chybějící proměnná = start
    selže s jejím jménem.
  - **Host (HST):** jeden idempotentní `deploy/container-install-ap-relay.sh`; nginx `nginx -t`,
    povolené a běžící jednotky, zdravé kontejnery; obraz musí existovat před startem jednotky.
  - **SELinux (SEL):** data Redisu `:Z` (jen jeho), adresář `ipc/` `:z` (sdílený), stejné
    písmeno pro stejný adresář všude.
  - **Neplatí:** SEG-1…4 (relay nemá úložiště vzorků ani jejich parser).
  - **Port UDP pro hole punching (M1c):** relay naslouchá na **jednom veřejném portu UDP**
    (výchozí 3478/udp, obvyklý port STUN; rootless kontejner porty pod 1024 neotevře; nastavitelný) jen proto, aby zařízení zjistilo svou veřejnou adresu –
    odpovídá malým paketem, nic nepřeposílá. Je to **písemná odchylka od RUN-5** (publikace
    mimo `127.0.0.1`) a potřebuje pravidlo ve firewallu hostu.
  - **Po MVP:** media relay (UDP, přeposílání) – odchylka od RUN-5 se rozhodne a zapíše s ním.
- **Logy relay:** relay loguje vše – kdo se připojil, odkud, čím, s jakým výsledkem; logování
  převzaté z access-manageru (`log.py`, `audit.py`) a rozšířené:
  - **tvar řádku je deterministický log událostí z `ithaca-lib`** (zákon 9, A2): pevné pořadí
    klíčů, události z katalogu `ap-log-events.md`, stejný kodér jako klient;
  - **provozní log** procesu – JSON na řádek, běžný provoz `stdout`, potíže `stderr`; jen to, co
    nastane dřív, než je znám realm (veřejné API `compat`, chybný handshake, neznámý realm);
  - **auditní stopa realmu** – jedna událost na řádek: `connect`, `disconnect`, `register`,
    `account_created`, `account_reset`, `device_add`, `device_added`, `device_list_stored`,
    `device_list_refused`, `session_open`, `session_close` (důvod konce a bajty každým směrem),
    `email_failed`, `admin_created`, `admin_login`, `admin_logout`, `write` (změna správcem); kanál `ap.audit`, pole
    `event`, `realm`, `node`, `device_id`, `user_id`, `client_address`, `outcome` (přesně podle
    katalogu `ap-log-events.md`), čas přidává logger;
    **je-li znám realm, jde událost do auditu a nikam jinam**; retence 30 dní;
  - nikdy tajemství, tokeny, kódy ani klíče; e-mail zkráceně; délka textové hodnoty max. 64 znaků.
  - Úložiště: audit v Redis Streams po dnech (`audit:{realm}:RRRR-MM-DD`, TTL 30 dní) –
    uzly jsou bezstavové a konzole čte jedno místo; provozní log jde i do omezeného streamu
    (posledních N řádků na uzel).
- **Administrační rozhraní relay** podle konzole access-manageru:
  webová konzole; **MVP: čtení logů** (audit po pohledech: připojení, registrace, správci, vše;
  provozní log) **a správa realmů** – počet slotů (výchozí 256) a zamčení realmu pro nové
  registrace nastavuje správce (každá změna je v auditu); přihlášení účtem **`relay-admin` v realmu
  `ap`** (dva kódy TOTP z po sobě jdoucích oken, logika access-manageru); účet založí správce
  při instalaci příkazem relay (CLI); relace jen v paměti, časy v UTC, CS/EN; přihlášení
  i odhlášení správce jsou v auditu.
- **Distribuce programu přes relay:** obraz relay přibalí program `apssh` sestavený ze **stejného
  commitu `ithaca-lib`** jako jádro relay (Linux přeloží obraz sám, Windows převezme z `relay/dist/`
  a soubor z jiného commitu odmítne) s manifestem (soubor, systém, velikost, SHA-256, commit);
  program má SSH (`exec`) a je to jediný soubor se zakompilovanou libssh (LGPL-2.1) – balík nese
  texty licencí a postup, jak si program sestavit s vlastní libssh ze zdrojů na témže commitu;
  jádro relay se staví bez SSH a PAM;
  relay na `/` ukáže stažení a základní návod, `GET /download/<soubor>` vydá jen soubory z manifestu
  (`relay/README.md`). **Podmínka (zákon 2):** program stažený z relay může relay podvrhnout
  i se stránkou a součtem zároveň – SHA-256 na téže stránce chrání jen proti poškození přenosu,
  ne proti podvrhu. Důvěra v program smí stát jen na zdroji mimo relay: dnes vlastní sestavení ze
  zdrojů, později podpis vydavatele klíčem, který na serveru neleží (M1e). Stránka i tato kapitola
  to říkají věcně; relay pohodlí stažení nabízí, důvěru nenese.
  **TODO (plán, nic z toho dnes neplatí):** (1) podpis sestavených souborů – soukromý klíč drží
  vydavatel na svém počítači (ne na serveru, ne v DNS), chráněný heslem; podpis vedle stažení;
  ověření `ssh-keygen -Y verify` (Windows 10+ i Linux); (2) veřejný klíč vydavatele v DNS jako TXT
  záznam domény (zástupně `_apssh.example.org`), DNS spravuje někdo jiný než relay; ověřuje člověk
  nástrojem systému, ne stažený program; postup ověření i v dokumentaci na GitHubu (stránku relay
  může útočník upravit); nainstalovaný apssh má klíč zabudovaný, DNS jen pro první instalaci
  a výměnu klíče; (3) DNSSEC domény (dnes bez něj, odpověď DNS lze cestou podvrhnout); (4) otisk
  klíče služby relay v DNS k porovnání před prvním připnutím; (5) sestavení pro macOS a CI;
  (6) instalátory a podpis kódu systémem (M1e); (7) podpis obrazu relay a jeho ověření při startu;
  (8) záznam ID obrazu a manifestu stažení při vydání; (9) reprodukovatelné sestavení.
- **Integrita obrazu relay:** základní obrazy připnuté digestem, knihovna commitem, závislosti
  Pythonu ze zamčeného seznamu se součty (`--require-hashes`); obraz se staví na serveru. Nepřipnuté
  zůstávají balíčky apt stavby, commit gitu je SHA-1 a obraz není podepsaný – správce hostitele ho
  může vyměnit. Integrita obrazu chrání provoz, ne důvěrnost: ta stojí na koncových zařízeních
  (zákon 2; podrobně `relay/README.md`, „Integrita kontejneru“).


---

# Část B – aplikace apssh (vzdálený přístup)

## B1. Co aplikace dělá

- **Jedna aplikace `apssh`** – nativní GUI (okno `ithaca-lib` `gui`, ikona v liště, B5), umí
  všechno; CLI (`apssh exec`, `apssh call`) je doplněk. V Nastavení **zaškrtávátko role**:
  - **klient** – jen se připojuje k vlastním zařízením (shell, příkazy, soubory, tunely,
    prohlížeč obrazovky);
  - **server** – jen přijímá spojení (SSH server, shell a příkazy pod účtem z hesla, obrazovka
    a vstup);
  - **obojí** (výchozí pro počítač).
  Role je v `ap.device.json` (`role`: `client` · `server` · `both`) a zařízení ji hlásí relay
  v `hello`; příchozí spojení relay předá jen zařízení s rolí `server` nebo `both`
  (výjimka: aplikace z konfigurace relay `realm.<jméno>.client_role_applications` (jinak
  `connect.client_role_applications`), výchozí žádná, v nasazení `chat` jen v realmu `apchat`, a k nim pomocná relace `direct` mezi vlastními zařízeními). apssh běží
  **jen v přihlášené relaci uživatele** (B4). Jedno řídicí spojení na zařízení, jedna identita,
  jedna registrace.
- Relace končí v nativním shellu (zsh / PowerShell). Platformy: macOS 26, Windows 11; **Linux v terminálovém
  režimu** (bez okna: `apssh` z příkazové řádky a z Pythonu, role klient i server, shell `bash`
  účtu, sftp, tunely; bez obrazovky a Remote Ready).
- **Příkazy (`exec`)** vykoná na cíli shell – na Macu výchozí shell účtu (zsh), na Windows
  `pwsh` 7, je-li nainstalovaný, jinak `powershell.exe -NoProfile -NonInteractive -Command`
  (jako OpenSSH `DefaultShell`); příkaz se mu předá celý jako text (citace jako OpenSSH pro
  Windows – kvůli `git-upload-pack '…'`). **`exec` přes roury, bez PTY** – stdout a stderr
  zvlášť, výstup vždy **UTF-8** (na Windows vynucené kódování výstupu PowerShellu); ConPTY
  (65001) **jen pro interaktivní shell**. Návratový kód příkazu; chyba spojení nebo hesla =
  kód 255 (jako `ssh`).
- **Soubory jen přes sftp** (libssh, LGPL): `scp`, `sftp`, VS Code i okno Soubory v GUI; čte
  a zapisuje s právy účtu z hesla. Žádný rsync ani librsync v apssh; kdo chce `rsync`, volá ho
  přes `apssh call` a musí ho mít na obou stranách. Okno Soubory zapisuje do `<jméno>.part` a přejmenuje
  až po dokončení; **přerušený přenos naváže od konce `.part`** (sftp čte a zapisuje od offsetu).
- Funkce (MVP): **shell** a příkazy (SSH `session`), sftp, tunely `-L/-D/-R`; **most**
  (obrazovka s ovládáním). Schránka je v M2, zvuk po MVP, šifrované disky v M3.
- Kompatibilita: `ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code přes `ProxyCommand apssh call <cíl>`.
  `apssh call` mluví s běžícím apssh přes **místní IPC jen pro stejného uživatele** (Windows
  pojmenovaná roura s ACL účtu, macOS unixový soket `0600` v profilu). SSH klíč hostitele je
  softwarový klíč v profilu – pravost už prokázal ap obal, proto `apssh ssh-config` vygeneruje
  blok s `HostKeyAlias <device_id>` a `StrictHostKeyChecking no` pro tento alias; jméno uživatele
  v SSH se ignoruje (vždy účet, pod kterým apssh běží). Heslo chce SSH jen při prvním spojení
  zařízení (B2); `ControlMaster` není potřeba (klient OpenSSH pro Windows ho neumí).
- Vzdálený přístup **jen mezi vlastními zařízeními uživatele** (kontakty k němu nemají přístup,
  pokud to politika výslovně nepovolí – výchozí ne).
- **Vestavěný chat** (část C) – volitelný, výchozí vypnutý.

## B2. Politika schválení (nad A8.2, řez R4)

- **Spojení = klíč zařízení + heslo účtu OS na cíli**: volající se přihlásí
  klíčem zařízení ze seznamu (čip) a **heslem uživatelského účtu OS cílového zařízení** – toho,
  který apssh na cíli ukazuje v info bloku (B5). Cíl heslo ověří přes OS (Windows `LogonUser`
  s `LOGON32_LOGON_NETWORK` – jen ověření; jméno ve tvaru účtu: místní `.\jméno`, Microsoft účet
  `MicrosoftAccount\e-mail`, Entra `AzureAD\upn`; macOS `ODRecord verifyPassword`), **neukládá ho**; heslo jde jen uvnitř ap obalu. Cílový účet je
  vždy **ten přihlášený, pod kterým apssh běží**; shell a příkazy běží pod ním (apssh je spouští
  jako své podprocesy). 3 špatná hesla → blokace 15 min (uložená v profilu – přežije restart,
  na dvojici volající zařízení × účet); apssh blokuje dřív, než by zasáhlo zamykání účtu OS
  (Windows výchozí 10 pokusů), takže cizí zařízení účet v OS nezamkne. **Žádná záložní cesta** – účet bez hesla
  (např. jen PIN Windows Hello, Microsoft účet bez hesla, Entra bez hesla) se nepřipojí; info blok
  na to upozorní. Spike S1 ověří místní, Microsoft i Entra účty.
- **Heslo v kanálu SSH, jednou, povolení trvá do odvolání** (zákon 3: identitu zařízení nese
  ap obal, účet na cíli heslo v SSH – vrstvy se nemíchají):
  - **První spojení** volajícího zařízení: SSH server na cíli chce **keyboard-interactive – heslo
    účtu OS** a ověří ho přes OS. V GUI ho apssh vyžádá dialogem a předá svému SSH klientovi;
    `ssh` / `git` / VS Code přes `apssh call` se zeptají samy (běžná výzva SSH).
  - Po úspěchu si cíl **v paměti** zapíše **povolení pro toto volající zařízení** (zařízení se
    při každém spojení prokazuje čipem v ap obalu). **Další spojení** téhož zařízení (shell,
    příkaz, sftp, tunel, i z `ssh` / `git` / `rsync` / VS Code) SSH server přijme s ověřením
    `none` – heslo se znovu nezadává.
  - **Povolení ukončuje uživatel, který se připojuje** (Odpojit na volajícím – apssh pošle cíli
    požadavek SSH `access-end@apssh` a zavře spojení). **Jinak trvá do odvolání** – bez časové
    meze, nezávisle na nečinnosti, zamčení volajícího ani jeho odpojení od relay.
  - Odvolat ho jde i na cíli (stav · Odpojit, B5). Povolení se nikam neukládá: konec apssh na
    cíli (odhlášení, restart) ho ruší. Volající si heslo nepamatuje.
  - Relay povolení nevidí, nevyrobí ani neprodlouží.
  - **Služba bez obsluhy** (program nad knihovnou, např. tunel z webového serveru): heslo se zadá
    **při ručním startu služby** a program ho drží **jen v paměti** (nikdy na disku, v prostředí
    ani v logu; paměť se při konci nuluje). Když spojení spadne, služba ho **sama obnovuje**
    (opakování jako u řídicího spojení, A3) a heslem z paměti se znovu přihlásí, kdykoli ho cíl
    chce (např. po restartu apssh na cíli). **Heslo se zadává znovu jen po restartu služby
    / serveru.** Okenní aplikace si heslo nepamatuje vůbec.
- **TOTP z telefonu jen tam, kde se mění důvěra:** registrace a přidání zařízení
  (přes relay). Adresa zařízení nehraje roli – připojit se jde odkudkoli (A7).
- **Profil:** shell, příkazy, sftp, `-L`, `-D` zapnuto; `-R`, `-A`, ukládání přepisů vypnuto;
  most podle politiky v B3 (obrazovka *povolit s indikátorem*).
  Co profil nepovoluje, SSH odmítne. Relace bez zděděných fd/handle, ve vlastní skupině procesů /
  Job Object, **bez oprávnění aplikace** (macOS: podprocesy se spouštějí s odmítnutím
  odpovědnosti TCC, aby nezdědily Nahrávání obrazovky a Zpřístupnění apssh).
- **Tunely – vše konfigurovatelné na vlastní kartě Nastavení · Tunely:** přebíráme, co umí SSH
  (`-L`, `-D`, `-R`, adresa naslouchání, cíle), a nastavuje se to na jedné kartě. Role server:
  které druhy jsou povolené, **kam smí tunel vést** (jen PC samo · síť za PC · seznam
  adres a portů), kde naslouchá `-R` (127.0.0.1 · rozhraní). Role klient: uložené tunely
  k zařízením (místní port, cíl, zapnout / vypnout). Výchozí: `-L` a `-D` jen na PC samo
  (localhost), `-R` vypnuto, naslouchání jen na 127.0.0.1.
- **Odkud přijímat** (napřímo) přijde s přímou cestou po MVP; v MVP jde vše přes relay.

## B3. Most

- Kanály `apssh.bridge` (řízení, schránka, záloha obrazu) a datagramy apssh media (obraz, zvuk,
  vstup). **Lokální politika** každé strany pro každé zařízení: co dovolím / co si beru; hodnoty
  povolit / zeptat se / zakázat (výchozí: obrazovka *povolit s indikátorem* – heslo účtu už
  prokázalo vlastníka; ovládání *zeptat se* – bez odpovědi do 30 s zamítnuto; zvuk *zeptat se*;
  schránka *zakázat*); indikátor na obou
  stranách, nouzová brzda. Vše na kartách Nastavení (Obrazovka, Schránka, …).
- **Obrazovka (MVP):** snímá apssh v relaci přihlášeného účtu (Windows DXGI Desktop Duplication,
  macOS ScreenCaptureKit s oprávněním Nahrávání obrazovky); obraz proudem v SSH kanálu.
- **Kodek obrazovky „apssh dlaždice“** (jako VNC ZRLE / Tight): snímání hlásí změněné oblasti
  a posuny (`GetFrameDirtyRects` / `GetFrameMoveRects`, `dirtyRects`); plocha v **dlaždicích
  64×64**, posílají se jen změněné (hash); dlaždice s málo barvami jako **paleta + indexy**,
  jinak surové pixely; **bezeztrátově, 24 bit** (volitelně úsporných 16 bit); posun jako
  **CopyRect**; kurzor zvlášť; vše přes **jeden proud zstd** na spojení (úroveň 3, nastavitelná;
  lz4 jen kdyby zstd nestíhal). Klient drží kopii plochy a dokresluje změny. HW H.264 pro
  oblasti s videem je **po MVP** (deferred). Karta Nastavení · Obrazovka: kodek, úroveň,
  dlaždice, barvy. Vstup: CGEvent / SendInput (fyzický kód i znak); **klávesy v MVP:**
  ⌘ ↔ Ctrl a fyzický kód podle rozložení cíle (karta Nastavení · Ovládání). **Sjednocení zkratek
  ve stylu Windows** (překlad akcí při ovládání i místně na obou počítačích) je cíl **po MVP**
  (deferred). Zvuk: WASAPI loopback (miniaudio), Core Audio process tap /
  ScreenCaptureKit; Opus 10 ms. Schránka: text, RTF/HTML, obrázky; citlivé položky ne.
- **Schránka:** přepínač „Sdílet schránku“ v otevřeném spojení (výchozí vypnuto); kanál
  `apssh.bridge`; na cíli ji obsluhuje apssh v relaci přihlášeného účtu. Typy text, RTF/HTML, obrázky; citlivé položky ne; limit
  velikosti. Vše na kartě **Nastavení · Schránka** (povolit, směry, typy, limit – výchozí 10 MB).
  Soubory zkopírované ve Finderu / Průzkumníku schránkou nejdou (na to je okno Soubory).
  Schránka je vždy ta relace, ve které apssh běží.
- V MVP obraz proudem přes TCP; pak apssh media (cíl pod 30 ms v LAN).

## B4. Běh aplikace – jen v přihlášené relaci

- **apssh běží pod účtem uživatele, až po jeho přihlášení.** Na obou platformách je potřeba
  **start stroje a přihlášení uživatele** (první po startu); do té doby je zařízení pro ostatní
  offline. Spuštění po přihlášení: Windows – automatické spuštění v relaci uživatele (klíč Run /
  Plánovač úloh „při přihlášení“), macOS – LaunchAgent. **Žádná systémová služba, žádný agent
  plochy, za běhu žádná práva správce.**
- **Jeden proces** v relaci: GUI, řídicí spojení, SSH server (role server), shell a příkazy jako
  podprocesy, snímání obrazovky, vstup, schránka. Relace bez zděděných fd/handle, ve vlastní
  skupině procesů / Job Object.
- **Zamčená obrazovka:** relace dál běží – shell, příkazy, soubory, tunely jdou; obraz a ovládání
  zamčené obrazovky ani **výzvy UAC** ne (zabezpečená plocha patří systému) – klient ukáže
  „obrazovka je zamčená“. Odhlášení uživatele = apssh končí, zařízení offline.
- **Režim Remote Ready** (odchod od počítače, relace zůstane odemčená pro přístup na dálku):
  - v apssh tlačítko **Remote Ready** → odpočet 5 s → **místní obrazovka zčerná**: okno přes
    celou obrazovku, které je **vyřazené ze snímání** (Windows `WDA_EXCLUDEFROMCAPTURE`, macOS
    výjimka v ScreenCaptureKit, okno nad vším) – na dálku je vidět skutečná plocha. Na Windows
    okno a hook drží **pomocný proces s `uiAccess=true`** (podepsaný, v Program Files – instaluje
    ho MSI), aby byl nad nabídkou Start, oznámeními, Alt+Tab i oknem s vyšší integritou; kurzor
    na místě skrytý, systémový zvuk ztlumený;
  - apssh drží relaci **odemčenou** (Windows `SetThreadExecutionState`, macOS `IOPMAssertion` –
    žádný spořič ani uspání displeje; zámek z GPO, Dynamic Lock, víko a tlačítko napájení dál
    platí – zamknou skutečně, a to je v pořádku);
  - **místní klávesnice a myš nikam do systému nedojdou:** hook / event tap na vlastním vlákně
    **spolkne vše**; projde jen vstup na dálku **označený tajnou značkou apssh** (Windows
    `dwExtraInfo`, macOS `kCGEventSourceUserData`) – jiné vložené události (klávesnice na
    obrazovce, hlasové ovládání, cizí procesy) se spolknou taky;
  - **místní vstup** → dialog v angličtině **„End remote session?“** s polem pro heslo účtu; znaky
    do pole plní apssh sám ze spolknutých kláves (fokus okna nehraje roli) a ověří je jako v B2;
    správné heslo → režim končí, ukáže se původní plocha; **cokoli jiného** (špatné heslo, další
    klávesy) → okamžitě **skutečný zámek systému**;
  - **Ctrl+Alt+Del** na Windows (nejde zablokovat) → apssh pozná přepnutí plochy a počítač
    **zamkne** (`LockWorkStation`; stejně se zachová i výzva UAC na dálku – zabezpečená plocha);
  - **hlídací proces** (samostatný, mimo Job Object apssh) čeká na **puls** apssh a pomocníka;
    zamkne při pádu, **zaseknutí** (chybějící puls), vypnutí hooku / event tapu systémem
    (`LowLevelHooksTimeout`, `kCGEventTapDisabledByTimeout`), zapnutém Secure Event Input na
    macOS, uspání a probuzení a chybě displeje / DWM;
  - **připojení dalšího monitoru** (i projektoru, zrcadlení) se ignoruje: černé okno leží na
    **každém** displeji; při změně zapojení displejů (Windows `WM_DISPLAYCHANGE`, macOS
    `CGDisplayRegisterReconfigurationCallback`) ho apssh hned položí i na nový; přenos na dálku
    zůstává na původních monitorech;
  - **macOS:** režim kiosku platí jen pro aplikaci v popředí, proto se na něj nespoléhá – chrání
    spolknutí vstupu a hlídací proces; programový zámek Macu nemá veřejné API, proto apssh při
    zapnutí ověří nastavení **„vyžadovat heslo ihned“** a „zámek“ = **uspání displeje**; bez
    tohoto nastavení Remote Ready na Macu nezapne a řekne proč;
  - k počítači nemá nikdo co chodit – zámek aplikace je slabší než zámek systému, proto každý
    pokus u počítače končí skutečným zámkem. **Bez časového omezení** – trvá, dokud ho uživatel
    neukončí. Výchozí vypnuto; konfigurace na kartě Obrazovka.
- Přístup před přihlášením (přihlašovací obrazovka, Ctrl+Alt+Del, UAC na dálku) je odložený
  (deferred). FileVault / BitLocker s PINem tím odpadají – bez přihlášení nic neběží.
- **Fuzzing ap obalu je podmínka vydání.** Instalace se správcem (pkg / MSI), podepsané.
- **Oprávnění macOS** (aplikace podepsaná Developer ID, hardened runtime, notarizace; průvodce
  při prvním spuštění je vyžádá a ukáže stav v Nastavení · oprávnění OS):
  - **Nahrávání obrazovky** (ScreenCaptureKit; macOS ho čas od času znovu potvrzuje – u
    počítače bez obsluhy klient ukáže „obrazovka není povolena“);
  - **Zpřístupnění** (vstup, event tap v Remote Ready);
  - **Místní síť** (macOS 15+);
  - **Plný přístup k disku** – průvodce o něj požádá (bez něj shell a sftp nevidí Dokumenty,
    Plochu a Stažené; stav ukáže Nastavení · oprávnění OS).

## B5. GUI

**Návrh rozhraní je stránka [`docs/gui/apssh-gui.html`](../gui/apssh-gui.html)** – jedna předloha pro
nativní okno (macOS, Windows) i pro webové rozhraní apssh v kontejneru (konfigurace a terminál,
viz odložený modul Workbenche). Stránka bere data jen přes jeden objekt `backend`; rozložení
a texty se drží v ní, okno je podle ní.

Nativní okno (`ithaca-lib` `view`/`gui`, vzor `ithaca-legacy-wlib/app/gui`), ikona v liště /
oznamovací oblasti. Záložky podle role: **klient** – Zařízení (seznam, Připojit), Spojení, Most
(prohlížeč); **server** – stav (kdo je připojen, Odpojit), žádosti k potvrzení, co profil povoluje,
Most (co dovolím); vždy Nastavení · Služba (relay, realm, **role**, registrace,
přidání zařízení) a info blok. Dále: Spojení (kanály, **přepis** přes `term` s maskováním při vypnutém ECHO), Historie,
Profil, Zařízení, Most, Disky, **Chat** (je-li zapnutý), Služba (stav), Nastavení (mapování
kláves – placeholder, displej, oprávnění OS). **Info blok**: uživatelský
účet OS zařízení, verze apssh, verze OS a **poslední adresy** zařízení z relay; totéž vidí vlastní zařízení účtu v seznamu zařízení
(zařízení ho hlásí relay jako metadata), aby volající věděl, heslem kterého účtu se přihlásí.
Údaje dodané relayem (účet, adresy) jsou označené jako **neověřené**.

## B6. Disky (nad řezem R6)

- **Trezor** ve formátu Cryptomator (obsah AES-256-GCM, jména AES-SIV); hlavní klíč = sdílené
  tajemství uživatele `secret("apssh", "vault")` (R6): obalené pro každé zařízení, služba ho vydá po
  TOTP, v paměti, offline 12 h.
- **Google Disk** – svazek (File Provider) / jednotka G: (`fsmount` / Cloud Files, S18); každé
  zařízení mluví s Googlem přímo (OAuth PKCE, token jen na zařízení); vlastní projekt Google Cloud.
- **ithaca-drive** – úložiště šifrovaných souborů na serveru, svazek / jednotka I:, vlastní REST přes
  443, kvóty, koš, verze; ověření identitou zařízení. Služba aplikace apssh (ne protokolu), stav
  v souborovém úložišti serveru.
- Sdílené nastavení disků jako tajemstvím zašifrovaná data u služby.

---

# Část C – vestavěný chat v aplikaci apssh

Požadavek uživatele (2026-12-10): aplikace apssh pro Mac a PC má **chat už vestavěný**; je na
uživateli, zda ho povolí, a jak bude vidět (skrytý, svítí pro přátele …). Chat zároveň ověřuje, že
API vrstvy A je obecné – používá jen veřejné API, nic zvláštního.

| Volba v Nastavení → Chat | Co znamená |
|---|---|
| **vypnuto** (výchozí) | chat se nezobrazuje, nepřijímá zprávy ani pozvánky; vzdálený přístup funguje dál |
| **zapnuto – skrytý** | zprávy přijímám a posílám, nikdo nevidí, že jsem online (ani „naposledy viděn“) |
| **zapnuto – svítí pro mé zařízení** | online mě vidí jen má vlastní zařízení |
| **zapnuto – svítí pro přátele** | online mě vidí kontakty (volitelně jen vybraní) |

- **S kým:** vlastní zařízení (poznámky a soubory mezi Macem a PC) a **přátelé = kontakty** (R7) –
  pozvánka jen osobně (QR na displeji, žádný e-mail ani odkaz; apchat `contacts.md`), povinné porovnání
  kódu bezpečnosti, nebo **„Přidat přítele v okolí“** v LAN (R8) – i bez účtu a bez internetu (místní režim).
- **Jak:** `send(peer, "chat", zpráva)` (R5) – doručí se na všechna zařízení příjemce i na ostatní
  zařízení odesílatele, i offline; kdo je zrovna online, ten si píše živě kanálem `chat.messages`
  (L3). Přílohy přes ithaca-drive / disky (odkaz, šifrované).
- **Politika (A8.2):** nový kontakt → *zeptat se* + porovnání kódu bezpečnosti; zprávy od kontaktu →
  *povolit*; od neznámých → nic (pozvánku lze přijmout, nebo zahodit; volitelně „nepřijímat
  pozvánky“).
- **Oddělení od vzdáleného přístupu:** kontakt z chatu se **nedostane** ke shellu, ploše ani diskům –
  vzdálený přístup dál jen pro vlastní zařízení (politika apssh, kap. B1).
- **Okno:** záložka / panel Chat (konverzace, kontakty, stav svícení); ikona v liště ukazuje
  nepřečtené zprávy jen když je chat zapnutý.
- **Historie:** v zařízení šifrovaná; záloha přes `secret("chat", "history")` (R6).
- Telefony později (chatová aplikace pro iOS / Android nad stejným API). Co chatu zatím chybí
  (deferred): push pro probouzení telefonů.

---

# Část D – realizace

## D1. ithaca-lib

Komponenty knihovny podle vrstev jsou v [`ithaca-lib` A11](https://github.com/alchy/ithaca-lib/blob/main/docs/ap/design.md). `ithaca-lib` je v apssh
**submodul `deps/ithaca-lib`**: změny knihovny se dělají v něm a commitují do upstreamu
`ithaca-lib`, apssh pak posune ukazatel submodulu.

## D2. Repozitář a sestavení

```
apssh/
  app/      aplikace apssh (GUI, role klient / server) – vrstva B
  relay/    ap-relay (Python, základ access-manager; jádro z ithaca-lib přes vazby),
            šablony stránek a konzole, nginx, Redis, kontejnery (`relay/deploy/`)
  drive/    ithaca-drive (kontejner)
  docs/     spec, protokoly, stránka
  apssh-run.sh / apssh-run.ps1
```

Protokol (vrstva A) i GUI a síťové moduly žijí v `ithaca-lib` (doplňují se tam); `apssh` repo
obsahuje aplikaci a relay (segmentace podle A1 a D1). Licence
Apache-2.0. Repo je veřejné → zástupná jména serveru.

## D3. Spiky

S1 heslo účtu OS v keyboard-interactive u ssh/git/VS Code, další spojení `none` (povolení zařízení); místní, Microsoft a Entra účty; `ODRecord` · S4 libssh + mbedTLS · S6 ap obal
(zlaté vektory, fuzzing) · S7 WebSocket přes nginx a **přes zásobník OS** (WinHTTP, `NSURLSession`: zpoždění malých rámců, propustnost, výpadek, přihlášení k proxy – před M1b, A3) · S9 Windows libssh + ConPTY + **sftp server na Windows** (cesty `/C:/…`, UTF-8↔UTF-16, atributy) · S10 okno ithaca-lib
na Windows · S11 identita v čipu, offload; oprávnění macOS (TCC, odmítnutí odpovědnosti u podprocesů) · S13 latence obrazu · S14 vstup · S15 zvuk · S16 služba
a agenti · S17 průchod sítěmi · S12 / S18 / S19 disky · S20 identita v čipu (podpis hashe handshaku) ·
**S21 škálování relay: Redis cluster, pub/sub mezi uzly, směrování druhé nohy, perzistence AOF** ·
**S22 API vrstvy A na referenčním chatu (testovací aplikace v testech knihovny)** · **S24 hledání v LAN: DNS-SD na macOS a Windows, multicast, izolace klientů, firewall, PAKE (CPace vs. SPAKE2)** · **S25 MLS: mlspp nad `crypto` (bez OpenSSL) vs. OpenMLS** · **S8 hole punching – převzít princip, ne kód (volba uživatele): seznamku, kandidáty, zkoušení dvojic a značku paketu píšeme sami podle ověřených předloh; jediná otázka na hotovou knihovnu je spolehlivá vrstva nad UDP:** postup a měření NATů podle Tailscale (relay + povýšení na přímou cestu, stejný tvar jako apssh) a libp2p (DCUtR); značka prvního paketu podle WireGuardu (`mac1` – na neplatný paket se neodpovídá); kandidáti a zjištění veřejné adresy podle ICE / STUN (RFC 8445, 8489; kandidát na knihovnu: libjuice); spolehlivá vrstva nad UDP z hotové knihovny (QUIC: ngtcp2, picoquic, msquic; nebo KCP) – výběr podle licence, velikosti a překladu na třech systémech; měří se: zachování portu, závislost mapování na cíli, doba života mapování, úspěšnost na skutečných sítích · **S26 soket Redisu mezi dvěma rootless účty** · **S27 Remote Ready: pomocník
`uiAccess`, spolknutí vstupu, hlídací proces, zámek Macu**.

## D4. Milníky

- **M1 – MVP** se staví v pěti krocích; každý končí celkem, který jde spustit a vyzkoušet.
  Uvnitř kroku se postupuje **po řezech** (R1 registrace, R2 přidání zařízení, R4 spojení), ne po
  vrstvách; pravidla vrstev (A1) platí dál.
  - **M1a – páteř:** registrace (e-mail, QR, 5 min), přidání druhého zařízení, spojení přes relay
    443 a `exec` příkazu; relay (access-manager + `ithaca-lib`) s Redisem, jeden uzel; identita
    zatím **softwarovým klíčem za portem čipu** (stejný port jako falešný čip v testech, ve vydané
    aplikaci vypnutý); jen příkazová řádka. Spike S11 (čip) běží souběžně.
    **Zkušební sestavy M1a:** (1) Windows – relay – **tentýž Windows s druhým profilem**
    (`ITHACA_CONFIG_DIR`, A2); (2) Windows – relay – **Linux** v terminálovém režimu; relay místně
    (localhost, různé porty) i na zkušebním serveru. Na Linuxu bez čipu zůstává softwarový klíč
    (soubor `0600` v profilu). Že je klíč bez čipu, ví jen zařízení samo – `device_info`
    (`ap-messages.md`, kap. 3) pro to pole nemá.
  - **M1b:** interaktivní shell, sftp, tunely, `apssh call` (`ssh`, `git`, VS Code),
    **identita v čipu** (TPM, Secure Enclave), proxy, okno aplikace (role klient / server) na macOS
    a Windows, přepis.
    **Zkušební scénář tunelů:** webový server na stroji s veřejnou adresou (Linux, terminálový
    režim) předává požadavky službě na počítači doma za NATem – `nginx` → místní port → tunel
    `-L` v apssh → služba doma; program v Pythonu nad knihovnou tunel drží a po výpadku obnoví. **Konfigurace
    služby je JSON** (`ap.json`, `io::LayeredConfig` z `ithaca-lib`, A2) – žádný nový formát. Heslo se zadá
    při ručním startu programu a drží se jen v paměti (B2).
  - **M1c – přímá cesta:** hole punching (A3 cesta 5) – přímé spojení přes NAT, vždy s pádem
    na relay; relay dostane port UDP pro zjištění veřejné adresy. Spike S8 před ním.
    Důvod priority: přenos obrazovky a dat přes relay je pomalý a placený (GB na serveru).
    **Značený první paket:** první paket přímé cesty nese značku odvozenou ze společného
    tajemství dvou zařízení účtu (ECDH jejich dohodových klíčů z podepsaného seznamu, HKDF
    s číslem časového okna); zařízení na paket bez platné značky **neodpoví** – veřejný nebo
    přesměrovaný port vypadá pro cizí zavřený. Důvěru dál nese ap obal, značka jen zmenšuje
    plochu útoku. **Ručně zadaná adresa** zařízení (přesměrovaný port) je další zdroj kandidátů
    vedle seznamky na relay. Odvozené porty, časová okna bez relay a hádání portů až podle S8
    (`deferred.md`).
    **Udržovací pakety si apssh měří samo** (klient i server): výchozí interval 25 s; na pozadí
    zařízení z **druhého, zkušebního soketu** požádá protějšek (zařízení na přímé cestě nebo
    seznamku relay) o **odpověď se zpožděním** N sekund a zkouší rostoucí N (30, 60, 120, 300);
    nejdelší N, po kterém odpověď ještě prošla, je doložená doba života mapování na routeru.
    Interval = polovina této doby, v mezích 15–120 s; hodnota se pamatuje pro síť (podle vnější
    adresy) a měří se znovu při změně sítě nebo po ztrátě cesty. Zpožděnou odpověď dostane jen
    ověřený protějšek (značený paket), aby nešla zneužít k odrážení provozu. Naměřené hodnoty
    jdou do logu událostí.
    **Zkoušky:** tento Windows za NATem ↔ Linux na veřejné adrese, **oběma směry** – Windows volá
    Linux (průchod NATem ven) i **Linux volá Windows za NATem** (Windows musí vyslat první, souhru
    dá seznamka; na serveru stačí odchozí UDP, firewall pustí odpověď);
    **První měření (2026-12-13, bez relay, dva skripty UDP):** Windows za domácím NATem ↔ Linux
    na veřejné adrese prošlo oběma směry bez zásahu do firewallu serveru; domácí router
    **přepisuje zdrojový port**, ale přiděluje **stejný vnější port pro všechny cíle** – vnější port
    je tedy nutné zjistit (seznamka / STUN), pevný domluvený port bez seznamky tu neprojde;
    **Životnost mapování (2026-12-13, `tools/nat/lifetime_probe.py`, tentýž router):** záleží na
    tom, zda spojení před odmlkou chvíli žilo. Po jediné výměně paketů vydrží mapování 10 s, po 14 s
    už je pryč; po 6 s provozu (paket každou sekundu) vydrží 90 s a mezi 90 a 150 s zaniká.
    Z toho pro návrh: prvních několik sekund po navázání posílat často (≤ 2 s, aspoň 5 s), teprve
    pak přejít na naměřený interval; výchozích 25 s platí jen pro „zahřáté“ spojení; měření
    životnosti klientem musí probíhat na zahřátém spojení, jinak vyjde zbytečně krátké. Jeden
    router, jedno měření – jiná zařízení se mohou chovat jinak.
    dvě zařízení za **různými** NATy (druhá síť, např. mobilní připojení) – skutečný hole punching;
    dvě zařízení v jedné síti (místní kandidáti).
  - **M1d:** vzdálená plocha (kodek „apssh dlaždice“) a ovládání – těží z přímé cesty.
  - **M1e:** Remote Ready, podepsané instalátory, fuzzing (podmínka vydání).
- **M2:** zvuk, schránka, apssh media (UDP), další cesty
  transportu, zprávy a schránka (R5), mapování kláves.
- **M3:** sdílená tajemství (R6) a disky (trezor, Google Disk, ithaca-drive); kontakty (R7)
  a **vestavěný chat** (vlastní zařízení a přátelé, volby svícení), **hledání a párování v LAN,
  místní režim bez služby**.
- **M4:** passkey (fáze 2), škálování relay na víc uzlů v provozu (S21 ověřeno už v M1).

---

# Část E – model hrozeb

Kdo může útočit, co vidí, co zmůže, co ho zastaví a co zbývá.

**Zásada: ovládnutí relay nesmí nic způsobit.** Relay není
kotva důvěry: všechno, co relay drží nebo rozhoduje (účty, tajemství TOTP, sloty,
tokeny), je jen **brána proti cizím**. Důvěru mezi zařízeními nesou jen věci, které relay
nepodvrhne: klíče v čipu, seznamy podepsané uživatelským klíčem, kódy bezpečnosti porovnané
očima, heslo účtu OS na cíli a šifra od konce ke konci. Napadený relay smí ublížit jen
**dostupnosti** (blokovat, zdržet) a vidí **metadata**; nesmí číst obsah, přidat zařízení do účtu
ani se připojit k počítači. Každý nový krok se proti této zásadě kontroluje.

| Útočník | Co vidí | Co zmůže | Co ho zastaví | Zbytkové riziko |
|---|---|---|---|---|
| **Napadený relay** (ap-relay + Redis, včetně tajemství TOTP) | metadata (kdo, kdy, IP, objem), e-maily, veřejné klíče, obalená tajemství, šifrované zprávy MLS, tajemství TOTP (umí vyrobit kód) | blokovat, zdržet, zahodit zprávy; zadržet nový seznam | identita v čipu, šifra od konce ke konci, seznamy podepsané uživatelským klíčem s řetězem `previous_list_hash` a výměnou `(version, hash)` mezi zařízeními, ověřený dohodový klíč při obalení, kódy bezpečnosti porovnané očima, heslo účtu OS na cíli, MLS | dostupnost a metadata |
| **Útočník v LAN** | šifrovaný provoz, ohlášení (dočasné id, jméno) | podvrhnout se do párování, rušit | PAKE s kódem na obou zařízeních, měnící se identifikátory | DoS v LAN |
| **Pozorovatel sítě / inspekce TLS** | jméno relay (SNI), velikosti, časy | nic víc | dvě vnitřní šifry (obal relay, ap obal) | analýza provozu (kdy a kolik) |
| **Ukradený počítač** (vypnutý / zamčený) | nic | nic bez přihlášení do OS | šifrování disku OS (FileVault / BitLocker – doporučit), klíč v čipu | **v MVP bez odvolání:** kdo se do OS přihlásí, má uživatelský klíč – trvalé riziko účtu do rotace (po MVP) |
| **Ukradený počítač** (přihlášený) | data relací a chatu v něm, tajemství v paměti (offline doba) | spojit se s vlastními zařízeními uživatele; podepsat vlastní seznam | heslo účtu OS na cíli – **ne u cílů, které má počítač právě odemčené** (povolení trvá do odvolání, B2) | **v MVP trvalé riziko účtu** (odebrání a rotace po MVP); odemčené cíle jsou přístupné bez hesla, dokud povolení někdo neodvolá |
| **Ukradený telefon** (odemčený) | chat, TOTP | číst chat, potvrzovat 2FA | telefon nepřidá zařízení, nemá uživatelský klíč ani tajemství vzdáleného přístupu | chat (odvolání po MVP) |
| **Ukradený telefon + počítač** | vše daného uživatele | vše, co uživatel (hesla OS jen se znalostí) | heslo účtu OS na cílech | v MVP trvale (odebrání po MVP) |
| **Malware v počítači** (práva uživatele) | vše, co uživatel | vše, co uživatel | mimo rozsah apssh (ochrana koncového zařízení) | plný přístup uživatele |
| **Malware se správcem** | vše | vše včetně služby | mimo rozsah | – |
| **Napadené úložiště** (Google, ithaca-drive) | šifru, počet a velikosti souborů | smazat, vrátit starou verzi | Cryptomator (obsah i jména), verze a koš | metadata velikostí |
| **Zneužití registrace / spam** | – | zakládat účty, rozesílat pozvánky | limity, ověření e-mailu, „nepřijímat pozvánky“, nejde zjistit existenci účtu | otevřená registrace = stálá péče |

# Otevřené otázky

| # | Otázka | Stav / návrh |
|---|---|---|
| O7 | **Externí bezpečnostní posouzení** protokolu (L2, L4, MLS) a průběžný fuzzing (OSS-Fuzz / libFuzzer). K posouzení i: vlastní obalení tajemství vs. HPKE (RFC 9180). | rozhodne se později, před vydáním |
