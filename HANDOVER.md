# HANDOVER – stavba apssh (MVP, milník M1)

Předávací zpráva pro implementačního agenta. Stav k 2026-12-13. Návrh je hotový, revidovaný
(kritická revize bezpečnost + vývoj zapracovaná) a rozdělený do dvou repozitářů. Jádro protokolu,
L1 bez proxy, C API, Python a relay stojí (kap. 6); tvůj úkol: **dostavět M1** podle zadání níže.

**Zadání uživatele jsou zákony** (`docs/spec/design.md`, kap. 0 – devět bodů). Technickou
specifikaci smíš **přepracovat**, kdykoli to zákony udrží lépe nebo jednodušeji: rozhodni, zapiš
platný stav do zadání a zdůvodni v popisu commitu. Uživatele se ptej jen na to, co zákony
nerozhodují a co je jeho volba (peníze, certifikáty, přístupy, chování viditelné uživateli).

## 1. Kde je zadání (zdroj pravdy)

| Co | Kde |
|---|---|
| **Část A – protokol** (vrstvy L0–L6 `ithaca::ap`: síť, kryptografie, identita, služba, API pro C++ i Python; řezy R1–R8; komponenty knihovny A11) | `deps/ithaca-lib/docs/ap/design.md` |
| **Závazné formáty** (při rozporu se zadáním platí ony): katalog řídicích zpráv a chyb, schéma CDDL, L2 bajt po bajtu (obaly, rámce, datová noha), seznam zařízení, katalog událostí logu | `deps/ithaca-lib/docs/protocols/ap-messages.md`, `ap-messages.cddl`, `ap-protocol.md`, `ap-registry.md`, `ap-log-events.md` |
| API knihovny po komponentách (C++, C API, Python) | `deps/ithaca-lib/docs/api/` (`ap_control.md`, `ap_connection.md`, `ap_transport.md`, `ap_c.md`, `ap_python.md` …) |
| **Část S** – server `ap-relay` (Python, access-manager, Redis, nginx, nasazení podle `CONTAINER-RULEZ`, logy, administrace); **B** – aplikace `apssh`; **C** – chat; **D** – repo, spiky, milníky; **E** – model hrozeb | `docs/spec/design.md` |
| Co je **záměrně mimo MVP** (nestavět) | `docs/spec/deferred.md` |
| Návrh v obrázcích krok za krokem (mockupy dialogů, stavy chyb) | `docs/architektura.html`, část **K · Krok za krokem** (zelené rámečky „Rozhodnuto“ = rozhodnutí uživatele); přehled stavu stavby v části 6 („Stav stavby“) |
| Návrh GUI (okno, karty, texty) | `docs/gui/apssh-gui.html` |
| Relay: provoz, nasazení, testy | `relay/README.md`, `relay/deploy/` |
| Živá zkouška proti běžícímu relay · měření NATu | `tools/live/README.md` · `tools/nat/README.md` |
| Pravidla pro kontejnery na cílovém hostu | repo `alchy/workbench`, `docs/security.md` (62 pravidel, výklad pravidlo po pravidlu) |
| Základ relay | repo `alchy/access-manager` – kód se převezme do `apssh/relay/` a rozšíří (S) |
| Konvence knihovny | `deps/ithaca-lib/docs/README.md`, `docs/architecture.md`, `docs/guides/file-header.md`, `docs/layers.json` |

## 2. Repozitáře a jak commitovat

- **apssh** (`alchy/apssh`): aplikace apssh (`apssh/`: program, `apssh gui`, SSH, `osauth`, libssh), apchat (`apchat/`), relay (`relay/`), dokumentace. `ithaca-lib` je
  **submodul `deps/ithaca-lib`** (`alchy/ithaca-lib`).
- Kód protokolu, kryptografie, sítě a Python vazeb patří do **`ithaca-lib`** (v submodulu);
  aplikace a relay do **apssh**. Po změně v knihovně: commit a push v `deps/ithaca-lib`, pak v apssh
  posunout ukazatel submodulu a commitnout.
- **Pracuj ve větvi** `apssh-m1` v obou repech (do `main` knihovny smí jen koordinátor – pravidlo
  ithaca-lib). Commit a push po každém ucelené kroku; po dokončené a ověřené fázi slučuj `main` sám a pushni (pravidlo níže).
- Zprávy commitů končí řádkem `Co-Authored-By: …` podle tvého prostředí. Žádná tajemství, klíče
  ani lokální nastavení v gitu.

## 3. Pravidla (závazná)

- **Komunikace a dokumentace česky** s diakritikou; **identifikátory anglicky**, celá slova;
  komentáře v kódu česky **bez** diakritiky.
- **Názvy polí vždy celými slovy** – CBOR, JSON, `ap.device.json`, klíče v Redisu (`version`, ne `v`).
- Každý zdrojový soubor má hlavičku `@component`, `@purpose`, `@depends`; lint
  `python3 tools/codemap.py --root . --lint --layers docs/layers.json` musí být čistý; nové
  komponenty zapiš do `docs/layers.json`.
- Vrstvy L0–L6 podle A1: závislost jen o vrstvu níž; **L2, L4 a kodeky L5 bez I/O** (sans-I/O);
  síť a vlákna jen L1 a L6; chyby hodnotou (`Result<T>`), žádné výjimky v knihovně.
- **Python je plnohodnotné API** (A8.5): `ithaca.ap` (`ap.core`, `ap.server` pro relay, `ap.Device`); logika protokolu se v Pythonu **nikdy nepíše podruhé**; testy shody C++ = Python.
- **macOS a Windows vždy jako jeden návrh** – stejné chování, rozdíl jen v adaptéru.
- **Zásada E:** napadený relay nesmí nic zmoci (jen dostupnost a metadata). Každý krok proti ní
  zkontroluj.
- Udržuj to **jednoduché** – žádné mechanismy navíc, které zadání nechce.
- **Před implementací čehokoli se podívej do `ithaca-lib`, zda to už neřeší** (pravidlo
  uživatele). Síťovou vrstvu a kryptografii neřeší, mnoho dalšího ano – přehled je v A2 (tabulka):
  `Result`, JSON / CBOR, `LayeredConfig`, složka konfigurace, `ithaca::log`, `tasks`, `process`,
  okno a widgety. Nová závislost nebo vlastní náhrada hotové komponenty jen s důvodem zapsaným
  v zadání. Platí i pro zadání úkolu agentovi: napiš mu, kterou komponentu má použít.
- **Chybu v `ithaca-lib` oprav rovnou, bez ptaní** (pravidlo uživatele) – s testem, který ji
  hlídá, a ohlas ji ve zprávě. **Stávající API knihovny neměň:** žádné přejmenování, změna
  signatur ani chování, na které se spoléhají jiné aplikace. Co protokol potřebuje navíc, se
  jen **přidává**: nová funkce, přetížení (overload) stávající metody, třída odvozená od
  stávající, nová volba s výchozí hodnotou = dosavadní chování. Síťová vrstva v knihovně není,
  tam se přidává volně – ale vždy **podle konvencí knihovny** (port + adaptér, vrstvy
  a `layers.json`, hlavička souboru, pojmenování, `Result`, dokumentace `docs/api/`, testy).
- **Scénáři „Linux na veřejné adrese ↔ Windows za NATem, přímo“ se věnuj průběžně** (pokyn
  uživatele 2026-12-13): každá vrstva, která přibude (obal mezi zařízeními, spolehlivá vrstva,
  SSH, tunel, obrazovka), se v něm zkusí hned, ne až v M1c – nejdřív přímo mezi dvěma adresami,
  potom se seznamkou. Měřicí skripty jsou v `tools/nat/`, výsledky se zapisují do zadání (M1c).
- **Do `main` knihovny se slučuje po základním ověření protokolu** (pokyn uživatele 2026-12-13).
  Základní ověření = jádro protokolu (obaly, seznam zařízení, automaty řídicího spojení klient
  proti serveru v paměti, zlaté vektory) prochází celou sadou testů na Windows i na Linuxu
  a lint je čistý. Do té doby se pracuje na `apssh-m1`. Slučuje koordinátor; `main` aplikace
  (`apssh`) slučuje koordinátor sám po dokončení fáze a rovnou pushne (pokyn uživatele 2026-12-13).
- **Stavový automat řídicího spojení je v knihovně na obou stranách** (rozhodnutí 2026-12-13):
  knihovna drží vše, co je vidět na jednom spojení – stavy (`unregistered` / `registered`), která
  zpráva je kdy dovolená, párování požadavků a odpovědí, meze a časy, tvary výsledků, důvody
  `bye`. Relay drží jen to, co potřebuje stav sdílený mezi spojeními – úložiště, TOTP, e-mail,
  limity, doručování; dostává od knihovny typované příkazy a vrací typované výsledky. Klientský
  i serverový automat se testují proti sobě v paměti, bez sítě. Staví se v kroku L5 + C API
  + Python; `relay/ap_relay/core.py` (dříve `core_api.py`) se podle toho zúžil.
- **Dokumentaci `ithaca-lib` aktualizuj průběžně** (pravidlo uživatele): každá změna v knihovně
  jde spolu s úpravou `README.md`, `docs/README.md`, stránky komponenty v `docs/api/`,
  `docs/architecture.md`, `docs/layers.json`, `3rd-party/VERSIONS.md` a mapy kódu
  (`docs/code-map/`). Zastaralý text, na který narazíš, oprav hned – i mimo svůj úkol.
- Když stavba ukáže, že zadání je špatně: navrhni opravu, nech ji uživatele rozhodnout a zapiš
  ji do zadání (platný stav, žádný deník rozhodnutí).

## 4. Rozsah M1 (MVP)

Mac ↔ PC odkudkoli **přes relay** (443, firemní proxy):

- `ithaca-lib`: L0 (`config`, `log`, `crypto` s identitou v čipu, `osauth`, systémová proxy),
  L1–L6 protokolu, C API, Python balíček a kola (macOS, Windows, Linux).
- `ap-relay` (Python nad `ap.server`, Redis – jedna instance, nginx, kontejnery).
- Aplikace `apssh` (GUI, role klient / server / obojí, běh jen v přihlášené relaci): registrace,
  přidání zařízení, spojení s heslem účtu OS, shell, `exec`, sftp, tunely,
  obrazovka (kodek „apssh dlaždice“), ovládání, Remote Ready, `apssh call` pro
  `ssh`/`git`/VS Code. **Schránka je až v M2.**

M1 se staví v pěti krocích **M1a–M1e** (M1c = přímá cesta, hole punching) po řezech (ne po vrstvách) – viz `docs/spec/design.md`, D4.

**Nestavět** (deferred): přímé spojení :2022 v LAN, hledání a párování v LAN, zvuk, schránku, okenní aplikaci pro Linux, odebrání
zařízení a rotaci, obnovu a záložní kódy, přístup před přihlášením, H.264, sjednocení zkratek,
UDP media, HTTP/2–3, MLS a chat, disky, telefon.

## 5. Pořadí stavby

M1 se staví v pěti krocích **M1a → M1e** (D4); každý končí celkem, který jde spustit. Uvnitř
kroku se jde **po řezech** (R1 registrace → R2 přidání zařízení → R4 spojení), ne po vrstvách.

**M1a – páteř** (cíl: program v Pythonu nad knihovnou zaregistruje účet, přidá druhé zařízení,
spojí se přes relay a pustí `exec`; totéž z C++):

1. **Základ:** překlad `ithaca-lib` na Windows (MSVC) a Linuxu bez GUI; volba
   `ITHACA_LIB_WITH_AP` (dříve `ITHACA_LIB_WITH_APSSH`); cizí knihovny (mbedTLS, libssh, CBOR) do `3rd-party/`.
2. **Formáty napřed:** `docs/protocols/ap-messages.cddl`, katalog `ap-log-events.md`
   a zlaté vektory (otisky, párovací kód, seznam zařízení, podpisy s kontextem, obalení).
3. **Jádro bez I/O:** `crypto` (softwarový klíč za portem čipu) → L2 → L4 → kodeky L5; ke každé
   části hned C API a Python (cffi) a test shody se zlatými vektory.
4. **Relay** v `apssh/relay/` nad `ap.server` (základ access-manager, Redis, jeden uzel);
   zkouška celku: klient v procesu proti relay v kontejneru.
5. **L1** (vlastní WebSocket, bez proxy) → **L6** (`Client`, registrace, přidání, spojení) →
   **L3** (SSH, heslo v keyboard-interactive, `exec`).

**Souběžně s M1a – spiky**, jejichž výsledek může změnit zadání (malý program + zápis výsledku):
**S11** identita v čipu (2 klíče P-256 v TPM / Secure Enclave, podpis, ECDH dohodovým klíčem,
oprávnění macOS) · **S4 + S9** libssh nad vlastním proudem, ConPTY a sftp server na Windows ·
**S1** heslo OS (místní, Microsoft, Entra účty; `ODRecord`) · **S7** WebSocket přes zásobník OS
a proxy (zákon 7 – musí být rozhodnuto před M1b).

**M1b – M1e:** podle D4 (M1c = hole punching, spike **S8** před ním); aplikace `apssh` po krocích sheetu K (0 → 8 registrace, P1–P4 přidání,
V1–V3 spojení, A1–A11). Spiky **S26** (soket Redisu mezi účty) a **S27** (Remote Ready) až
s nimi.

**Kdo co staví:** knihovnu (`deps/ithaca-lib`) agenti na modelu **Fable**, relay a aplikaci
(`apssh`) agenti na modelu **Opus**; koordinátor drží zadání, slučuje a kontroluje proti zákonům.

## 6. Stav stavby (2026-12-13)

Čtyři stavy: **hotovo, ověřeno** (kde) · **hotovo, neověřeno** · **rozpracováno** · **nezačato**.
**macOS není ověřený vůbec** – komponenty apssh na něm nikdo nepřekládal (potřebuje Mac uživatele).

| Vrstva / část | Co stojí (jméno v kódu) | Stav a kde |
|---|---|---|
| L0 | `crypto` (mbedTLS; softwarový klíč za portem čipu `DeviceKeys`; klient TLS `TlsClient` s ověřením úložištěm OS, vypnout nejde), `net`, `ap_codec`, `ap_events` (93 událostí) | hotovo, ověřeno – Windows; Linux jen jádro bez sítě; živě TLS proti relay (viz níže) · **nezačato:** identita v čipu (S11), `osauth`, systémová proxy |
| L1 | `ap_transport` (vlastní WebSocket přes TLS, HTTP GET, `LinkRunner`), `ap_connection` (`fetchCompat`, `ControlConnection`, `SessionConnection`, opakování pokusů) | hotovo, ověřeno bez proxy – Windows (testy proti místnímu serveru), živě `compat` + `hello` · **hotovo, neověřeno:** datová noha knihovnou proti živému relay · **nezačato:** proxy (S7), UDP a hole punching (S8) |
| L2 | `ap_secure` (obal relay Noise NK, ap obal Noise NN, rámce, výměna stavu seznamu, zavírací rámec, otisky, obalení) | hotovo, ověřeno – zlaté vektory na Windows i Linuxu, živě obal relay |
| L3 | SSH (libssh nad naším kanálem), heslo OS, `exec` | hotovo, ověřeno automaticky (Windows, Linux): `osauth`, `apssh_ssh`, `apssh_access`, C API 1.4.0, `apssh exec`; libssh (LGPL-2.1, použití schváleno uživatelem) zakompilovaná staticky za volbou `ITHACA_LIB_WITH_APSSH_SSH` (výchozí OFF), jedna kopie mbedTLS; Linux 151/151 se SSH, 148/148 bez · **neověřeno:** skutečné heslo účtu (LogonUserW / PAM), macOS |
| L4 | `ap_identity` (seznam zařízení, pravidla přijetí) | hotovo, ověřeno – Windows, Linux |
| L5 | `ap_control`: `ControlClient`, `ControlServer`, `DeviceSession` | hotovo, ověřeno – Windows; Linux; relay pytest proti jádru; živě jen `hello` |
| L6 | C API `ap_c.h` **1.3.0** (150 funkcí), sdílená knihovna `ap` (`ap.dll` / `libap.so`; aplikace apssh má vlastní `apssh` s `ap_*` + `apssh_access_*`), Python `ap.core` / `ap.server` (cffi) | C API, Python, fasáda `Device` s profilem na disku a program `apssh` hotovo, ověřeno (Windows; Linux) · relay nabízí na `/` stránku se stažením programu (`/download/`, nasazeno; do nginx na serveru přidány obě cesty, záloha konfigurace v `/root`); start uzlu s novým obrazem trvá ~40 s; místní služba s webovým rozhraním (`app/`, spuštění v `app/README.md`) hotovo – testy na Windows proti místnímu relay, živě jen připojení · **nezačato:** kola, asyncio API |
| relay | `relay/ap_relay` nad `ap.server` (`core.py` jediný importuje `ithaca.ap`): Redis, registrace, přidání, spojení, datová noha, konzole správce, nasazení | hotovo, ověřeno – pytest (fakeredis, skutečné jádro, `test_live_tool.py`); zkušební server: rootless podman, Redis na soketu, nginx s TLS; živě `compat` a `hello` · živě ověřena pošta, registrace, přidání a spojení (`tools/live`) · jádro relay se staví bez SSH, stahovaný program (jeden soubor, s `exec`) se SSH – oba z knihovny f16829a, nasazeno; webová služba `app/` umí `exec` (14 testů) |
| aplikace | návrh GUI | **nezačato:** okno, služba na pozadí, most, Remote Ready |

**Nasazeno f80056b:** `apssh gui` chce při startu v terminálu přístupové heslo (stejné pro stránku a pro příkazy z jiných zařízení, neukládá se), na kartách je graf přenosu. Interaktivní terminál `apssh shell <zařízení>` (cíl: `listen --allow-exec` nebo `gui`, konec `exit` nebo `~.`); ruční zkouška ve skutečném okně terminálu mezi dvěma počítači zatím neproběhla.

**Rozpracováno:** (1) nový vzhled GUI – jen návrh mimo repozitář, zatím nepřevedený; (2) okno terminálu v GUI nad `ClientConnection::shell` (xterm.js přibalit do programu, pozor na CSP).

**Hotovo a nasazeno (knihovna ed6bd51, 2026-12-14) – proxy a přímá cesta** (nahrazuje údaje „nezačato: proxy, UDP“ v tabulce výše):
- S7 proxy: nastavení systému i ruční (`--proxy`), PAC, ověření Negotiate/NTLM/Basic, tunel CONNECT (`docs/ap/proxy.md`).
- STUN na relay (UDP 3478, otevřeno ve firewallu) a zkouška průchodu NATem `apssh punch <zařízení>`.
- Přímá cesta UDP + KCP se záložní cestou přes relay, nastavení `direct` (`docs/ap/direct.md`).
- Ověřeno: Windows a Linux 162/162; `punch` mezi dvěma počítači v jedné LAN. **Neověřeno:** skutečná firemní proxy, průchod mezi dvěma různými NATy (hotspot), macOS.
- Chat mezi vlastními zařízeními (knihovna 2049e1c, nasazeno 2026-12-15): návrh `apchat.html`, příkazy `apssh chat`, `chat-history`, `chat-delete`, C API, Python. Ověřeno Windows a Linux 167/167. **Neověřeno:** dva skutečné počítače. **Nezačato:** stránka chatu v `apssh gui`, schránka na relay, kontakty jiných účtů, Android.

**Hotovo a nasazeno (a736ace) – cesty k relay v mapě:**
- Komponenty: `ithaca/net/route.h` (měření systémovým voláním, Windows `IcmpSendEcho`, Linux ICMP soket nebo UDP s `IP_RECVERR`; macOS nepodporováno), `ithaca/ap/device/route_share.h` (aplikace `route`, popis zprávy v `docs/protocols/ap-messages.md`, kap. 7.1), stránka „Mapa“ v GUI, příkaz `apssh route [host]`. Relay se neměnil.
- Domluvená pravidla: žádný dotaz (každý běžící `apssh` po 5 minutách změří cestu a obě strany si pošlou stejnou zprávu), bez přístupového hesla, nejvýš 64 skoků, jména se vkládají jen jako text, graf přenosu počítá veškerý provoz. Relay se kreslí jen tehdy, když přes něj spojení vede.
- Vzhled: graf rozložený silami, počítače na neviditelné elipse, soukromé skoky před první veřejnou adresou na vnitřních elipsách (k-tý skok na k-té), čára vychází z počítače směrem k prvnímu routeru.
- Oba počítače potřebují novou verzi: starší by cestu neposlal a ukazoval by nepodporovanou příchozí žádost.
- Ověřeno: Windows 158/158; Linux 157/158 při e96a6ba a opravený test cesty zvlášť (ICMP i UDP). Neověřeno: mapa mezi dvěma skutečnými počítači, macOS.

**Stav 2026-12-14:** okno aplikace je přímo v programu `apssh` (`apssh gui`, komponenta knihovny `apssh_local_ui`; služba v Pythonu `app/` je nahrazená, zůstává jako předloha); texty programu, okna, stránky a návodu jsou ve výchozím stavu anglicky, čeština volbou. Bezpečnostní revize knihovny (control, local_ui, secure, ssh, access, osauth) našla 10 nálezů, všechny opraveny; Windows i Linux 154/154; knihovna `77d5aa7` je v `main`, balíčky nasazené na zkušebním relay. Tabulka výše popisuje stav z 2026-12-13.

**Stav 2026-12-15 (rozdělení, větev `ap-cut`):** aplikace apssh (program, `apssh gui` – `LocalService` a stránka –, SSH, vzdálený přístup, `osauth`, libssh, C API `apssh_access_*`, Python `apssh_app`) se přestěhovala z knihovny do složky `apssh/` (vlastní CMake jako `apchat/`, volba `APSSH_WITH_SSH`); knihovna drží protokol ap, `ap_local_web` a C API jádra. Služba v Pythonu `app/` je smazaná.
Potom se vrstva protokolu přejmenovala z apssh na **ap** bez zpětné kompatibility (`ithaca::ap`, `ap_c.h`, `ap.dll` / `libap.so`,
`from ithaca import ap`, drát `/ap/v1`, `ap/1`, `ap-*/1`, profil `ap.*`, realm `ap`, kanály `ap.*`); aplikace apssh jméno drží.
Relay: balíček `relay/ap_relay` (`python -m ap_relay`), nasazení `ap-relay@.service`, `ap-redis.service`,
`ap-relay-container`, `ap-redis-container`, obrazy `localhost/ap-relay` a `localhost/ap-redis`, proměnné `AP_RELAY_*`,
hlavička `X-Ap-Proxy`; aplikace pro zařízení s rolí `client` z konfigurace `realm.<jméno>.client_role_applications`
(jinak `connect.client_role_applications`; výchozí `[]`, ukázka `["chat"]` jen v realmu `apchat`, relay přidá pomocnou `direct`).
Každá aplikace má vlastní realm: apssh `apssh`, apchat `apchat` (výchozí realm předává aplikace knihovně, `--realm` ho přebíjí;
stejný e-mail v obou realmech jsou dva účty; konfigurace: `realm.apssh.*`, `realm.apchat.*`, `admin.realm`). Na dedikovaném serveru běží kontejnery pod zamčeným účtem `containers` (domov `/home/containers`; ukázka a instalační skript mají výchozí jméno `apssh-relay`, volitelně `--user`/`--home`); realm `ap` z přejmenování se nepoužívá.
Data relay a profily ze starých jmen neplatí: Redis smazat, zařízení registrovat a přidat znovu.

**Stav 2026-12-15 (větev `ap-contacts`, dávka 1 úvodu do kontaktu):** relay a knihovna umí pozvánky mezi účty
(`invite_create` … `contact_list`, oznámení `invite_request` / `invite_cancelled` / `invite_result`, spojení po hraně
`ControlClient::connectContact`), konfiguraci `realm.<jméno>.contacts`, `realm.<jméno>.max_devices`, `contacts.max_edges`
(kód `ap_relay/contacts.py`, zprávy `ap-messages.md` kap. 7.3) a pomocníky `contact_invite.h` (kód, boxy, kód bezpečnosti; jméno
aplikace jde jako `label`). Chybí aplikační vrstva apchatu, okno a protokol v2 (prichozí relace od cizího účtu klient zatím
odmítá, `contact_list_update` a stav zařízení kontaktů nejsou) – viz `apchat/docs/contacts.md`, poznámky o odchylkách.

Milníky: **M1a rozpracováno** (zbývá živá zkouška `apssh exec` s heslem a celý průběh programem `apssh` mezi dvěma stroji
naživo); **M1b nezačato**; **M1c nezačato** v knihovně – zadání doplněné (značený první paket,
ručně zadaná adresa, samoměřený keepalive, zkoušky oběma směry), první měření NAT skripty
`tools/nat/` (Windows za NATem ↔ Linux na veřejné adrese oběma směry bez relay); **M1d, M1e
nezačato**. Totéž v obrázku: `docs/architektura.html`, část 6, „Stav stavby“.

**Ověřeno na Linuxu (2026-12-13, Rocky Linux 10, GCC 14):** celá sada knihovny 146/146 včetně
síťových komponent (`net`, TLS, `ap_transport`, `ap_connection`), síťové testy 40× za sebou
na jednom jádře a živá zkouška `ap-probe` proti relay (certifikát ověřený soubory CA distribuce).
Jednotky systemd pro relay a Redis jsou na zkušebním serveru nainstalované a zapnuté.
README knihovny může u stavu Linuxu zaostávat – platí tento odstavec.

## 7. Jak ověřit

```sh
# knihovna (v deps/ithaca-lib)
./ithaca-lib-run.sh clean -DITHACA_LIB_WITH_AP=ON   # Windows: .\ithaca-lib-run.ps1 clean -DITHACA_LIB_WITH_AP=ON
./ithaca-lib-run.sh test                                # nebo ctest --test-dir build --output-on-failure
python tools/codemap.py --root . --lint --layers docs/layers.json

# relay (venv mimo repozitář, viz relay/README.md, oddíl Testy)
cd relay && python -m venv <mimo-repo>/.venv && <mimo-repo>/.venv/bin/pip install -e ".[test]" \
  && <mimo-repo>/.venv/bin/python -m pytest

# živě proti relay (jméno relay jen na příkazové řádce, do repa nepatří)
ap-probe <relay> [realm]                       # C++, deps/ithaca-lib/examples/ap-probe
python tools/live/hello_probe.py <relay> [realm]  # totéž z Pythonu
python tools/live/ap_live.py register | device-add | connect | status   # celý průběh, potřebuje poštu relay
```

Postup živé zkoušky po krocích: `tools/live/README.md`; měření NAT: `tools/nat/README.md`.

## 8. Bezpečnostní body z revize, které se nesmí ztratit

- Podpisy handshaku: `ECDSA-P256-SHA256(kontext ‖ role ‖ h)`, kontext `ap/1 relay|e2e`, role
  `init|resp`, r‖s 64 B; odmítnout protějšek = já; volající ověří `target_device_id`; plné sady
  Noise (`Noise_NK_/Noise_NN_25519_ChaChaPoly_SHA256`); verze vyjednaná uvnitř ap obalu.
- Obalení tajemství jen na dohodový klíč s ověřeným `key_agreement_signature` (`ap-ka/1`).
- Seznam zařízení: `previous_list_hash`, stejná verze jen se shodnými bajty, `[list_bytes,
  signature]` bez překódování, výměna `(version, hash)` mezi zařízeními, seznam v `hello`.
- Relay: **nic nepodepisuje** (žádný klíč pro tokeny), TOTP v Redisu šifrované, `noeviction`,
  token nohy v prvním rámci (nikdy v URL / logu), blokace nikdy jen na e-mail, `X-Ap-Proxy`,
  ACL Redisu ze souboru v tmpfs. Na adrese zařízení žádné rozhodnutí nestojí.
- Přidání zařízení: jeden **párovací kód** (64 hex, nikdy nezkracovat), potvrzení na obou.
- Heslo OS **v kanálu SSH** (keyboard-interactive) při prvním spojení zařízení, pak povolení
  v paměti cíle do odvolání; `LOGON32_LOGON_NETWORK`, blokace v profilu dřív než zamykání OS;
  `exec` přes roury.
- Uživatelský klíč **ECDSA P-256, deterministický podpis**; porovnává se jen `list_bytes`.
- Remote Ready: pomocník `uiAccess`, spolknout veškerý místní vstup, tajná značka vlastních
  událostí, hlídací proces s pulsem mimo Job Object; Mac: „heslo ihned“ + uspání displeje.

## 9. Prostředí

- Tento počítač: **Windows 11 Pro** (Git Bash i PowerShell). Mac (macOS 26) je druhý stroj –
  co jde ověřit jen na Macu, označ a nech uživatele spustit.
- `ithaca-lib`: CMake 3.22+, C++20, Ninja; `./ithaca-lib-run.sh build|test`; Windows (MSVC)
  i Linux (Rocky Linux 10, GCC) se překládají, rozsah ověření je v kap. 6 a v README knihovny.
- Relay běží v Linuxu (rootless podman) – lokálně stačí kontejner nebo WSL; pytest relay běží
  i na Windows (fakeredis).
- **Zkoušky protokolu:** tento Windows ↔ relay ↔ tentýž Windows s druhým profilem
  (`ITHACA_CONFIG_DIR`) a Windows ↔ relay ↔ Linux v terminálovém režimu (zkušební server).
- Repozitáře jsou veřejné: v kódu, testech a dokumentaci jen zástupná jména
  (`relay.example.org`, `tomas@firma.cz`, `PC-pracovna`), žádné skutečné adresy ani e-maily.

## 10. Otevřené a rizika

- Zkušební server relay: přístup a pravidla nejsou v repu (repo je veřejné) – řekne uživatel.
- **Živá zkouška celého průběhu prošla 2026-12-13** proti relay na zkušebním serveru (nástroj
  `tools/live/ap_live.py`, dva profily na jednom stroji s Windows): registrace s e-mailem a TOTP,
  přidání druhého zařízení se shodným párovacím kódem, relace přes datovou nohu za nginx,
  16 MiB každým směrem se shodným obsahem (0,6–0,7 MiB/s, omezeno odesíláním domácí linky),
  řádné zavření. Pošta relay jde přes místní poštovní server hostitele. Zbývá totéž fasádou
  knihovny (program `apssh`) a mezi dvěma různými stroji (Windows ↔ Linux).
- **S11 identita v čipu** potřebuje Mac uživatele (Secure Enclave, oprávnění macOS) a TPM na
  Windows; do té doby softwarový klíč za portem `DeviceKeys`. macOS celkově neověřený.
- **S4 / S9 libssh nad naším kanálem** (proud ap obalu místo soketu), ConPTY a sftp server na
  Windows – nejistota pro L3 a celé M1a.
- **S7 proxy** (WinHTTP / NSURLSession, nebo CONNECT ve vlastním zásobníku) – zákon 7, musí být
  rozhodnuto před M1b; místo v kódu je připravené (`LinkOpener`).
- **S8 spolehlivá vrstva nad UDP** (QUIC nebo KCP z hotové knihovny; seznamku a hole punching
  převzít jako princip, ne kód) – před M1c.
- **Port UDP na relay a firewall serveru** jen se svolením uživatele.
- **O7** externí bezpečnostní posouzení a fuzzing – před vydáním.
- **Nasazení relay:** celý postup od holého serveru po běžící kontejnery (základ a zabezpečení serveru, účet `containers`, stavba obrazu na jiném stroji, přenos po jednom obrazu, ruční první spuštění, nginx pod nepřivilegovaným uživatelem na 8080/8443 s přesměrováním firewalld 80→8080 a 443→8443, ověření, aktualizace) je v `relay-deploy.html`; obraz se nestaví na cílovém serveru (1 CPU, ~1 GB RAM).
- **První nasazení na dedikovaný server (2026-12-15) – poznatky pro klienta a plachtu:**
  - GUI apssh: kroky zprovoznění (relay → připojit → vytvořit účet / přidat do účtu → schválit) jsou
    rozházené po kartách (Devices, Service); logický první krok má být na prvním místě, nebo průvodce
    připojením. Tlačítka účtu (Register, Add to account) jsou šedá, dokud není zařízení připojené
    k relay, a GUI neříká proč.
  - „Vytvořit účet“ s e-mailem, který relay už zná, účet **založí znovu** (id účtu je z e-mailu) a
    starým zařízením zbyde „Account lost“. GUI má před tím varovat a nabídnout „Přidat do existujícího
    účtu“. Po smazání profilu jediného zařízení účtu už nikdo nemůže schvalovat nová zařízení.
  - Systémová jednotka s `RestrictSUIDSGID` selže při prvním spuštění nového obrazu (kopie vrstvy);
    obraz je nutné jednou spustit ručně. Archiv `podman save` dvou obrazů dohromady dal po načtení
    stejné ID – přenášet po jednom.
  - Příklad nginx: regulární výraz `location ~ "…{1,16}…"` musí být v uvozovkách (opraveno).
  - Příklad nginx v repozitáři (`relay/deploy/nginx-ap-relay-*.conf`) nahrazuje starou jednosouborovou variantu (nginx jako root na 443): tři soubory podle živého serveru (zóny, umístění, tajemství `0640 root:nginx`) a ukázka serverů 8080/8443.
- Výsledky spiků mohou otevřít nové otázky – vždy k rozhodnutí uživateli.
