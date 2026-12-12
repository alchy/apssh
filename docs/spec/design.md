# apssh – návrh (platný stav)

**apssh = Autumn Partials SSH.** Tento soubor popisuje jen **platný stav** návrhu. Proč je co tak,
je v [decisions.md](decisions.md), co je záměrně odložené, v [deferred.md](deferred.md), otevřené
otázky pro implementaci v [revize-implementace.md](revize-implementace.md); starší verze jen
v historii gitu. Přehledová stránka v obrázcích je [`docs/architektura.html`](../architektura.html),
katalog zpráv [`docs/protocols/apssh-messages.md`](../protocols/apssh-messages.md).

Stav: 2026-12-12. Část A je plachta: vodorovně vrstvy L0–L6, svisle řezy R1–R8, matice A10.

## 0. Dvě nezávislé vrstvy

```
 ┌─────────────────────────────────────────────────────────────────────────────┐
 │ VRSTVA B – APLIKACE                                                          │
 │   apssh (vzdálený přístup: shell, plocha, zvuk, schránka, disky)              │
 │   další aplikace nad stejným protokolem – např. chat (referenční příklad)     │
 ├───────────────────────────── API apssh protokolu ───────────────────────────┤
 │ VRSTVA A – apssh PROTOKOL (framework v ithaca-lib)                           │
 │   služba a registrace · identita · zařízení a kontakty · žádosti a schválení  │
 │   (2FA) · spojení a kanály (SSH) · zprávy přes schránku · sdílená tajemství   │
 │   · transport (napřímo, 443, proxy) · šifrování od konce ke konci             │
 ├─────────────────────────────────────────────────────────────────────────────┤
 │ ithaca-lib: net · crypto · tunnel · … · OS a HW (macOS, Windows; iOS, Android později) │
 └─────────────────────────────────────────────────────────────────────────────┘
```

- **Vrstva A – apssh protokol** je obecný framework pro bezpečnou komunikaci mezi zařízeními
  registrovanými u služby: identita, registrace, párování, 2FA, spojení, kanály, zprávy. Je celý
  v `ithaca-lib` (klient i server) a aplikacím se ukazuje **jen přes API** (kap. A8, vrstva L6).
- **Vrstva B – aplikace** používají jen API. Aplikace **apssh** pro Mac a PC obsahuje dva moduly:
  **vzdálený přístup** (shell, plocha, disky – jen vlastní zařízení) a **vestavěný chat** (vlastní
  zařízení a přátelé – kontakty); chat si uživatel zapne, nebo ne, a zvolí, jak „svítí“ (část C).
  Chatová aplikace pro telefony přijde později nad stejným API.
- Zhruba podle OSI: vrstva A = relační a prezentační vrstva (identita, relace, šifrování, kanály)
  nad transportem; vrstva B = aplikační vrstva.

---

# Část A – apssh protokol (framework)

## A0. Principy a jak číst tuto část

- **Transparentní API:** aplikace nevidí síť, kryptografii, server ani transport; vidí uživatele,
  zařízení, kontakty, žádosti, spojení, kanály a zprávy.
- **Server nikdy nevidí obsah** spojení, zpráv ani tajemství – jen metadata (kdo, kdy, objem).
- **Dva faktory tam, kde se rozhoduje o důvěře:** zařízení (identita v čipu) + telefon (TOTP,
  později passkey); kolik vrstev bezpečnosti, volí aplikace (L6, bezpečnostní profily).
- **Navrženo i pro telefony** (iOS, Android); první implementace macOS a Windows (klient), Linux
  (server).
- **Aplikace jsou oddělené** jmenným prostorem (`apssh`, `chat`, …) – kanály, zprávy, politiky,
  tajemství.
- SSH je **kanálová vrstva protokolu** (multiplex kanálů RFC 4254) pro všechny aplikace.

**Spec jako plachta ve dvou směrech:**

- **vodorovně – vrstvy L0–L6** (kap. A1–A8): co vrstva dělá, její rozhraní a pravidla; tak je
  rozdělená i codebase;
- **svisle – řezy R1–R8** (kap. A9): funkce, které procházejí vrstvami (registrace, přidání
  zařízení, spojení, zprávy …) – postup a kdo v které vrstvě co dělá;
- **matice vrstvy × řezy** (kap. A10) – průsečík na jedné stránce.

## A1. Vrstvy a pravidla codebase

```
 L6  fasáda / API     Client, Registration, Contact, Request …; bezpečnostní profily; C API, Python
 ──────────────────────────────────────────────────────────────────────────────────────────────
 L5  service          rozhovor se službou: registrace, 2FA, přítomnost, schránka, pozvánky, registr
 L4  identity         zařízení, uživatelský klíč, podepsané seznamy, kontakty, kódy, tajemství
 L3  session          SSH kanály (libssh), schválení v přihlášení, datagramy (apssh media)
 L2  secure           obal relay, apssh obal, PAKE, MLS, obalení, klíče médií – jen kryptografie
 L1  transport        trubka bajtů: napřímo, WebSocket 443, CONNECT, :80; rámce, keepalive, obnova
 ──────────────────────────────────────────────────────────────────────────────────────────────
 L0  platforma        net · crypto (čip, offload) · discovery · kv (server) · systémová proxy
```

Pravidla (podmínka „hotovo“ každé vrstvy):

1. **Každá vrstva = samostatná komponenta** `ithaca::apssh::<vrstva>` s vlastním portem, falešnou
   implementací, testy a stránkou `docs/api/`. Závislost **jen o vrstvu níž**, hlídá lint
   `layers.json`. Aplikace smí používat **jen L6**.
2. **L2, L4 a kodeky L5 jsou bez I/O** („sans-I/O“): čisté stavové automaty – dostanou bajty
   / zprávu, vrátí bajty / událost; žádné sockety, vlákna, hodiny (čas se předává). Stejný kód
   v klientu i na serveru, testy bez sítě, snadný fuzzing, volatelné z Pythonu v testech.
3. **Síť a vlákna mají jen L1 a L6.** L6 má jedno vlákno služby se smyčkou (`tasks::Service`);
   pod ní nikdo nevytváří vlastní vlákna.
4. **Server = jiné složení stejných vrstev:** jádro protokolu (L2 obal relay, kodeky zpráv L5)
   je jedno, v `ithaca-lib`. `apssh-relay` je **aplikace v Pythonu postavená na access-manageru**
   (rozhodnutí uživatele, 2026-12-12), která jádro volá přes Python vazby `ithaca-lib`. Žádná
   logika protokolu není dvakrát.
5. **Schémata a verze:** každá vrstva má vlastní číslo verze a vyjednává ho; formáty na drátě
   v `docs/protocols/` (CBOR, generované kodeky); změna L5 nesahá na L2. **Názvy polí vždy
   celými slovy, žádné zkratky** (rozhodnutí uživatele: `version`, ne `v`) – platí pro CBOR na
   drátě, `device.json`, JSON API i klíče v Redisu.
   Katalog řídicích zpráv a chyb: [`docs/protocols/apssh-messages.md`](../protocols/apssh-messages.md).
6. **Aplikace mimo protokol:** most, obrazovka, vstup, schránka, disky jsou platformní komponenty
   `ithaca-lib`, ale **nepatří do `ithaca::apssh`**; aplikace (vzdálený přístup, chat) žijí v repu
   aplikace.
7. **Volby sestavení:** `ITHACA_LIB_WITH_APSSH` (celé), server bez GUI a médií, chat bez mostu
   a disků.
8. **Rozpočet velikosti:** vrstva do ~5 000 řádků; když přeroste, dělá dvě věci.
9. **Testy ve třech patrech:** jednotkové (sans-I/O jádra, zlaté vektory), shodové (C++ = Python),
   celé spojení (L6 proti falešné službě v procesu a proti relay s Redisem v kontejneru).

---

# Vodorovně – vrstvy

## A2. L0 – platforma (`ithaca-lib`)

| Komponenta | Dává vrstvám nad sebou | Adaptéry |
|---|---|---|
| `net` | rozhraní, adresy, identita sítě, změny sítě, TCP/UDP | BSD sockety · Winsock |
| `crypto` | AEAD, ECDH P-256, X25519, Ed25519, HKDF, AES-KW/SIV, scrypt; **identita v čipu** (P-256, Secure Enclave / TPM / StrongBox); offload do HW / OS | mbedTLS (PSA) · CryptoKit · CNG |
| `discovery` | ohlášení a hledání v LAN (DNS-SD / mDNS, UDP multicast) | Bonjour · DnsService (Windows) |
| `kv` | klient Redisu (jen server) | hiredis |
| systémová proxy | nastavení proxy, PAC/WPAD, ověření přes OS (NTLM/Kerberos) | CFNetwork · WinHTTP/SSPI |
| `config` | adresář konfigurace podle konvence ithaca-legacy (`ithaca::configDir()`), **jednotně pro macOS i Windows** – viz pod tabulkou | Known Folders · Foundation |
| `log` | logovací subsystém `ithaca::log` z ithaca-legacy (`sdk/util/log.h`): úrovně, kanály podle komponent, soubor s rotací v adresáři konfigurace (`openAppLog`), černá skříňka; **klient loguje vše** (služba do rozsahu stroj, GUI do rozsahu uživatel), nikdy tajemství, tokeny ani kódy | – |

**Kam se co ukládá (`config`, jednotně na macOS i Windows):** jedno pravidlo a **stejný podstrom
`.ithaca-config/apssh/`** na obou systémech; liší se jen kořen podle OS, stejně jako `configDir()`
v ithaca-legacy (vytvořit, ověřit zápisem, atomický zápis `.tmp` + přejmenování, odchylku hlásit
v logu a UI).

| Rozsah | Kdo čte | Windows | macOS | Co tam je |
|---|---|---|---|---|
| **stroj** | služba (`apssh-svc` jako SYSTEM / LaunchDaemon jako root) i agenti | `%ProgramData%\.ithaca-config\apssh\` | `/Library/Application Support/.ithaca-config/apssh/` | `device.json` – profil zařízení |
| **uživatel** | agent v relaci (GUI) | `%APPDATA%\.ithaca-config\apssh\` | `~/Library/Application Support/.ithaca-config/apssh/` | nastavení GUI a politiky panelu |

- **Proč dva rozsahy na obou systémech:** služba neběží pod uživatelem (domov SYSTEM je
  `systemprofile`, domov roota `/var/root`) a profil zařízení nesmí cestovat s uživatelem
  (Roaming `%APPDATA%`, synchronizace domovů) – patří stroji.
- **`device.json` má na obou systémech stejný formát** (plochý JSON jako `state.json`
  v ithaca-legacy): `device_id`, `name`, `device_class`, `signing_key_ref` (podpisový klíč),
  `key_agreement_key_ref` (dohodový klíč),
  `os_account`, `relay`, `realm` (vybraný v kroku 3), `service_key` (celý veřejný klíč relay
  z `compat`), `registration_state`. Jediné pole závislé na OS jsou hodnoty `signing_key_ref` a `key_agreement_key_ref`
  (název klíče v CNG / TPM, resp. tag klíče v Secure Enclave); soukromý klíč v souboru nikdy není.
- Záložní umístění (`~/.ithaca-config`) platí jen pro rozsah uživatel; rozsah stroj zálohu nemá
  – když nejde zapsat, služba nenaběhne a ohlásí to (instalátor adresář zakládá s právy jen pro
  službu a správce).

`ithaca-lib` je overlay nad HW a OS – kryptografie a síť se mohou přesunout do čipu / systému bez
změny vrstev nad ní.

## A3. L1 – transport (`apssh::transport`)

**Co dělá:** spolehlivou trubku bajtů (`Link`) a nespolehlivou (`DatagramLink`) k protějšku nebo ke
službě; nic neví o identitě ani obsahu.

| # | Cesta | Kdy |
|---|---|---|
| 1 | napřímo TCP (+ UDP) na port protokolu (výchozí 2022) | LAN, VPN, přesměrovaný port |
| 2 | služba: WebSocket přes TLS :443 | běžné sítě |
| 3 | služba přes HTTP proxy: `CONNECT :443` | firemní sítě |
| 4 | tunel v HTTP/2–3 (RFC 8441, MASQUE) | po MVP |
| 5 | :80 – WebSocket bez TLS nebo dlouhé dotazování | poslední záloha, po MVP |
| 6 | hole punching (napřímo přes NAT, s pádem na službu) | M4 |

- Zkouší souběžně, drží první funkční, na pozadí hledá lepší (`Dialer`); `Listener` pro port 2022.
- **Inspekce TLS po cestě nevadí:** vnější TLS je jen dopravní obal, systémová důvěra, bez
  pinování; důvěra stojí na identitách v L2. Skutečné HTTPS / WebSocket, nic se nepřestrojuje.
- **Relay musí mít TLS s platným veřejným certifikátem** – minimálně od bezplatné certifikační
  autority (Let's Encrypt, obnova přes ACME); self-signed se nepřijímá, klient ověřuje systémovou
  důvěrou. Proto adresa relay je v praxi FQDN; IP jen s veřejně platným certifikátem na tu IP.
- Malé rámce, keepalive, obnova relace po výpadku (token relace předává L2).
- Formát `docs/protocols/apssh-tunnel.md`.

## A4. L2 – secure (`apssh::secure`, sans-I/O)

**Co dělá:** všechny kryptografické konstrukce protokolu na jednom místě (snadné posouzení
a fuzzing); nic jiného.

- **Obal relay** – kdo smí na službu: handshake s identitou zařízení (vůči `apssh-relay`).
  **Konstrukce (rozhodnutí uživatele, 2026-12-12): Noise NK + podpis čipem.** (1) Zařízení zná
  veřejný klíč relay (X25519) z `compat` (krok 2), uložený v `device.json`. (2) Handshake Noise NK:
  zařízení jen s jednorázovým klíčem (čip X25519 neumí), relay se prokáže svým klíčem. (3) Uvnitř
  zařízení pošle veřejný klíč a **podpis hashe handshaku klíčem v čipu** (ECDSA P-256); relay
  ověří → ví, které zařízení to je. Obal relay je jen brána (zásada E), důvěru mezi zařízeními
  nenese.
- **apssh obal** – šifra od konce ke konci mezi dvěma zařízeními; prolog `apssh/1` + id zařízení;
  neznámá / odvolaná identita (rozhodne L4) → zavřít bez odpovědi.
  **Konstrukce (rozhodnutí uživatele, 2026-12-12): Noise NN + podpisy čipem na obou stranách.**
  (1) Handshake Noise NN – obě strany jen s jednorázovými klíči (čip X25519 neumí). (2) Každá
  strana pošle veřejný klíč a **podpis hashe handshaku klíčem v čipu** (ECDSA P-256). (3) Každá
  ověří, že klíč protějšku je v **seznamu zařízení podepsaném uživatelským klíčem** (L4) – tady
  vzniká důvěra, relay ji nepodvrhne. (4) Prolog `apssh/1` + obě id zařízení. Stejný kód jako
  obal relay (liší se, kdo podepisuje). Spike S20 jen ověří podpis čipem na obou platformách.
- **Párování v LAN krátkým kódem – standardní PAKE** (rozhodnutí uživatele): **CPace** (doporučení
  CFRG), záloha **SPAKE2** (RFC 9382) – protokoly navržené pro „dvě zařízení + krátký kód“, s důkazy
  bezpečnosti; ověření zlatými vektory z RFC. Pro uživatele stejné: oba vidí kód (6 číslic /
  4 emoji), porovnají a potvrdí. Výběr mezi CPace a SPAKE2 ve spiku S24.
- **Zprávy – MLS** (RFC 9420, rozhodnutí uživatele) místo vlastních obálek: standard IETF pro
  šifrované zprávy mezi více zařízeními, s **dopřednou bezpečností** a obnovou po kompromitaci;
  konverzace = skupina MLS (1:1 přítel = všechna zařízení obou; vlastní zařízení = skupina
  uživatele); **skupiny přátel** pak jsou jen další použití (dřív odložené). Služba (L5) je
  „delivery service“ MLS: schránka a úložiště key packages. Knihovna **mlspp** (Cisco, C++, BSD-2) –
  **pozor:** její kryptografie stojí na OpenSSL; spike S25 rozhodne mezi vlastním poskytovatelem
  kryptografie pro mlspp nad portem `crypto` (PSA, bez OpenSSL) a OpenMLS (Rust, MIT, vazba přes C).
  Identita v MLS = identita zařízení podepsaná uživatelským klíčem (L4).
- **Otisky klíčů (rozhodnutí uživatele: vždy aspoň 64 znaků ASCII):** otisk = **SHA-256** nad
  kanonickým tvarem veřejného klíče s předponou podle druhu (`apssh-device/1`, `apssh-user/1`,
  `apssh-service/1`) – stejné bajty klíče tak nedají stejný otisk v jiné roli. Zobrazení:
  **64 hex znaků** (0–9, A–F), ve **16 skupinách po 4**, 4 řádky po 4 skupinách; porovnává se
  vždy celý. Platí pro otisk zařízení (= id zařízení), **kód bezpečnosti** (otisk uživatelského
  klíče) i otisk klíče služby. Zkrácený tvar (`3F9A…0C21`) jen jako popisek v seznamech, nikdy
  k porovnání. **Přesné bajty (rozhodnutí uživatele, 2026-12-12):** `SHA-256(role ‖ 0x00 ‖ klíč)`,
  role ASCII bez ukončení; klíč: P-256 čipu nekomprimovaný SEC1 (65 B), Ed25519 a X25519 surový
  (32 B). Zlaté vektory v `docs/protocols/`.
- **Obalení tajemství** – pro identitu zařízení (ECDH P-256 + HKDF + AES-256-GCM).
- **Klíče médií** – HKDF z apssh obalu pro datagramy L3 (explicitní nonce, okno proti přehrání).
- Formát `docs/protocols/apssh-protocol.md`; zlaté vektory; **fuzzing je podmínka vydání**.

## A5. L3 – session (`apssh::session`)

**Co dělá:** kanály nad zabezpečenou trubkou.

- **SSH** (libssh nad mbedTLS) uvnitř apssh obalu: přihlášení identitou zařízení
  (`ecdsa-sha2-nistp256`), **háček schválení uvnitř přihlášení** (keyboard-interactive – čeká na
  rozhodnutí z L6), multiplex kanálů.
- **Kanály:** proud (SSH kanál), požadavek/odpověď, **datagram** (apssh media: tenký UDP protokol
  – FEC Reed-Solomon, bez opakování, řízení toku podle zpoždění; záloha proud). Typ kanálu je ve
  jmenném prostoru aplikace (`apssh.shell`, `chat.messages`, …); standardní SSH kanály
  (`session`, `direct-tcpip`, sftp) zůstávají pro aplikace, které je chtějí.
- Formát `docs/protocols/apssh-media.md`.

## A6. L4 – identity (`apssh::identity`, sans-I/O)

**Co dělá:** komu se věří. Žádná síť – úložiště přes port `IdentityStore`.

- **Zařízení:** identita v čipu (L0), **dva klíče P-256 v čipu** (rozhodnutí uživatele, 2026-12-12): **podpisový** = identita (id, otisk, podpisy handshaků obou obalů) a **dohodový** (jen k odemčení tajemství zamčených pro toto zařízení, např. uživatelského klíče); dohodový je podepsaný podpisovým a v seznamu zařízení jsou oba; uživatel porovnává jen otisk podpisového; **vzniká po instalaci** (první start služby, ještě před registrací – potřebuje ji i místní režim) spolu s **profilem zařízení** (id, jméno, třída, odkaz na klíč v čipu, adresa služby, stav registrace; umístění viz L0 `config`), id = otisk veřejného klíče; **třída zařízení**: počítač
  (hlavní – drží uživatelský klíč, potvrzuje a odvolává zařízení) / telefon (vedlejší – přidá se jen
  potvrzením na počítači, sám nepotvrzuje, dostane jen tajemství svých aplikací).
- **Uživatelský klíč identity:** podpisový klíč uživatele (sdílené tajemství jen na počítačích);
  podepisuje **seznam zařízení**; jeho otisk = **kód bezpečnosti** (přidáním zařízení se nemění).
  **Ed25519 v softwaru** (rozhodnutí uživatele, 2026-12-12); na disku jen **zamčený dohodovým
  klíčem čipu** daného zařízení – bez čipu ho nikdo neotevře.
- **Seznam zařízení – přesný tvar (rozhodnutí uživatele, 2026-12-12):** **deterministické CBOR**
  (RFC 8949 §4.2, vždy stejné bajty) `{version, user_id, realm, issued_at, devices: [{device_id,
  name, device_class, signing_key, key_agreement_key, key_agreement_signature, added_at}]}`
  + podpis Ed25519 uživatelským klíčem nad těmito bajty. `version` = verze seznamu (jen roste),
  `key_agreement_signature` = podpis dohodového klíče podpisovým klíčem čipu.
- **Kontakty:** uživatelský klíč přítele + jeho podepsaný seznam; pravidla: podepsané nové
  zařízení přítele → přijmout + upozornit; nový uživatelský klíč přítele → varování, zprávy stojí
  do nového ověření. Kontakt drží **uživatelský klíč a e-mail** přítele (e-mail = jeho adresa);
  uživatel si k němu smí dát **vlastní lokální alias** (vidí ho jen on, přítel ani služba ne).
- **Sdílená tajemství:** obalené kopie pro každé zařízení (konstrukce v L2), jmenný prostor podle
  aplikace, třída zařízení, offline doba (výchozí 12 h, `standard` 30 dní); **obnovovací klíč**
  (tajemství aplikací + uživatelský klíč).
- **Místní identity** (místní režim bez služby): kontakt platí místně; povýšení na účet = vazba
  podepsaná oběma zařízeními.
- Formát `docs/protocols/apssh-registry.md` (seznamy, obalená tajemství).

## A7. L5 – service (`apssh::service`)

**Co dělá:** rozhovor zařízení se službou po **řídicím spojení** (jedno na zařízení) a serverová
role téže logiky.

- **Služba a adresy:** relay nese jeden nebo více **realmů** (po instalaci realm `apssh`), adresy
  – **adresa uživatele = jeho e-mail** (rozhodnutí uživatele): pod ním se registruje, podle něj
  ho přítel najde a v chatu ho vidí; uvnitř systému je účet vedený pod neměnným `u_…` (změna
  e-mailu = přepis jedné vazby v relay). Federace později. Konfigurace po instalaci jde **po krocích** (rozhodnutí
  uživatele):
  1. zadá se **adresa relay** (FQDN nebo IP, volitelně port, výchozí 443; předvyplněná, MSI / pkg ji
     umí převzít jako parametr instalace);
  2. **„Použít“ = test:** spojení na relay a dotaz na verzi – **veřejné API** bez přihlášení
     `GET /apssh/v1/compat?client_version=<verze>`; **o kompatibilitě rozhoduje relay** (pravidlo: klient
     ≥ relay), odpověď nese verzi relay, minimální verzi klienta a otisk klíče služby;
  3. když verze projde, klient požádá o **seznam realmů**: `GET /apssh/v1/realms` → které realmy
     relay nese, **jaká je v nich kapacita** (sloty: celkem / volné) a zda jsou zamčené; uživatel realm vybere
     (instalace ho umí předvybrat). **Klient se připojí jen k volnému slotu:** v nabídce jdou vybrat
     jen nezamčené realmy s volným slotem; **když žádný není, nelze pokračovat**.
  - **Kapacita realmu:** po instalaci **256 slotů** v každém realmu; mění je **správce relay
    v administraci** (MVP). **Slot = uživatelský účet** (rozhodnutí uživatele): kdo už v realmu
    účet má, jen **přidává další zařízení** – slot nebere a plný ani zamčený realm mu nevadí.
  - **Zamčení realmu:** relay umí realm **uzamknout pro nové registrace** (`locked`), nastavuje
    správce v administraci (MVP); zamčený realm se v nabídce ukáže, ale vybrat nejde – jako plný.
  - **Klient rozliší příčinu** a chybu oznámí podle ní: nekompatibilní verze (aktualizovat) ·
    nedostupný relay / neplatný certifikát · žádný realm s volným slotem (nelze pokračovat).
  - Adresa relay, vybraný realm a otisk klíče služby se ukládají do profilu zařízení; každý krok
    se loguje (L0 `log`). Změna relay nebo realmu = nová registrace; místní kontakty zůstávají.
- **Uživatel** = účet svázaný s **e-mailem nebo unikátním id** (neměnné interní `u_…`); druhý faktor
  TOTP v `access-manager`. **Registrace otevřená všem** (rozsah se nepředpokládá velký): ověření
  e-mailu, limity registrací a pozvánek, služba neprozradí existenci účtu, smazání účtu smaže
  registr, schránku, obalená tajemství i data na ithaca-drive; logy metadat 30 dní.
- **2FA:** ověření TOTP u `access-manager` (`authenticate(user, {"totp": …}, purpose)` → verdikt),
  10 záložních kódů; ztráta telefonu i kódů = ztráta přístupu. TOTP **nic nešifruje** – otevírá
  bránu; tajemství TOTP se na zařízení nekopíruje.
- **access-manager je základ apssh-relay (rozhodnutí uživatele, 2026-12-12):** kód access-manageru
  ([alchy/access-manager](https://github.com/alchy/access-manager)) se převezme jako **předloha
  a rozšíří** o funkce relay; samostatný kontejner access-manager pro apssh odpadá. Relay tak sám
  drží uživatele `u_…`, tajemství TOTP (zakládání, ověření, anti-replay, omezování pokusů, platnost
  párovacího QR), auditní stopu a provozní log a webovou konzoli správce (přihlášení dvěma kódy) –
  vše podle zvyklostí access-manageru. **Jazyk:** Python (z access-manageru); jádro protokolu
  volá z `ithaca-lib` přes Python vazby. **Úložiště:** vše v **Redisu** – i účty a tajemství TOTP
  (souborové úložiště access-manageru se nepřebírá).
- **Známé adresy zařízení (rozhodnutí uživatele):** relay si u každého zařízení pamatuje IP
  adresy, ze kterých se připojilo. Řídicí spojení z **nové adresy** → relay chce **kód z telefonu**
  (TOTP přes `access-manager`) na tom zařízení; po ověření adresu přidá ke známým. Bez kódu
  zařízení z nové adresy nepustí dál než k zadání kódu.
- **Přítomnost (soukromá):** online jen tomu, komu uživatel dovolil, pro každou aplikaci zvlášť;
  „offline“ a „skrytý“ vypadají stejně.
- **Schránka zpráv** (delivery service MLS): TTL 30 dní, strop velikosti, potvrzení doručení,
  úložiště key packages MLS. Velká data ne – aplikace má vlastní úložiště.
- **Registr:** podepsané seznamy zařízení, obalená tajemství (vydání až po 2FA podle profilu),
  pozvánky a kontakty.
- **Žádosti přes službu (ATAP):** žádost o 2FA ke spojení předaná cílovému zařízení; schvalovací
  a registrační stránky služby (POST, kód žádosti); limit 5 min, 3 špatné kódy → blokace 15 min.
- **Serverová role – `apssh-relay`:** z `ithaca-lib` (C++, Linux, kontejner); **bezstavové uzly**
  za nginx, veškerý stav v **Redisu** (jediná databáze): trvalý registr s AOF + RDB
  (`appendfsync always`), dočasné s TTL (přítomnost, umístění řídicích spojení, okna registrace,
  žádosti, limity), schránka (Streams), směrování mezi uzly přes pub/sub (druhá noha spojení na
  uzel prvního s jednorázovým tokenem); Redis cluster nebo replika + Sentinel. Media relay (UDP)
  samostatně.
- **Provoz Redisu (rozhodnutí uživatele):**
  - **zálohy mimo server:** snímky RDB každou hodinu, 30 dní zpět, **šifrované** (obsahují e-maily
    a veřejné klíče; tajemství jsou i tak jen obalená); pravidelná zkouška obnovy;
  - **pravidla pro Redis Cluster:** klíče jednoho uživatele ve stejném slotu (hash tag `{u_…}`),
    aby šly transakce nad registrem; schránka a přítomnost v samostatných klíčích;
  - **paměť:** odhad registr ~ jednotky kB na uživatele, schránka až MB na zařízení (30 dní);
    **strop schránky na zařízení** (nejstarší se zahodí s upozorněním odesílateli); `maxmemory`
    s vyřazováním jen pro dočasná data (TTL), nikdy pro registr. `access-manager` (Python, kontejner) – relay je jeho aplikace s klíčem aplikace.
  Vše za nginx (TLS :443, nouzově :80), kontejnery podle `CONTAINER-RULEZ` (mimo repo).
- **Logy relay (rozhodnutí uživatele):** relay loguje vše – kdo se připojil, odkud, čím, s jakým
  výsledkem. **Vzor je `access-manager`** (součást řešení relay), komponenta logování se s ním ale
  **nesdílí** – jen se převezme jako inspirace, relay má vlastní (C++, `ithaca-lib`):
  - **provozní log** procesu – JSON na řádek, běžný provoz `stdout`, potíže `stderr`; jen to, co
    nastane dřív, než je znám realm (veřejné API `compat`, chybný handshake, neznámý realm);
  - **auditní stopa realmu** – jedna událost na řádek (`connect`, `disconnect`, `register`,
    `admin_login` …), pole `kind`, `t` (UTC), `device`, `user`, `origin`, `node`, `outcome`;
    **je-li znám realm, jde událost do auditu a nikam jinam**; retence 30 dní;
  - nikdy tajemství, tokeny, kódy ani klíče; e-mail zkráceně; délka hodnoty max. 256 znaků.
  - Úložiště (návrh): audit v Redis Streams po dnech (`audit:{realm}:RRRR-MM-DD`, TTL 30 dní) –
    uzly jsou bezstavové a konzole čte jedno místo; provozní log jde i do omezeného streamu
    (posledních N řádků na uzel).
- **Administrační rozhraní relay (rozhodnutí uživatele)** obdobně jako konzole `access-manager`:
  webová konzole; **MVP: čtení logů** (audit po pohledech: připojení, registrace, správci, vše;
  provozní log) **a správa realmů** – počet slotů (výchozí 256) a zamčení realmu pro nové
  registrace nastavuje správce (každá změna je v auditu); přihlášení účtem **`relay-admin` v realmu `apssh`** ověřeným přes
  `access-manager` (dva kódy z po sobě jdoucích oken TOTP), relace jen v paměti, časy v UTC,
  CS/EN; přihlášení i odhlášení správce jsou v auditu.
- Formát `docs/protocols/apssh-messages.md`, `apssh-registry.md`.

## A8. L6 – fasáda a API (`apssh`)

**Co dělá:** jediné, co vidí aplikace. Skládá L1–L5, drží vlákno služby, frontu událostí, politiku
aplikace.

### A8.1 Bezpečnostní profily – volí vývojář aplikace

**Vždy zapnuté (spodní hranice, nejde vypnout):** identita zařízení v čipu, šifrování od konce ke
konci, podepsaný seznam zařízení, server nevidí obsah.

| Vrstva | `strict` | `standard` | `minimal` |
|---|---|---|---|
| 2FA (TOTP) při registraci uživatele | ano | ano | ne – jen ověření e-mailu |
| přidání zařízení: porovnání otisku na počítači | ano | ano | ano |
| 2FA při přidání zařízení | ano | ano | ne |
| schválení příchozího spojení | vždy – heslo účtu OS na cíli | jen od nových protějšků | ne |
| 2FA při spojení | ne – zařízení + heslo; TOTP jen při registraci a přidání zařízení | ne | ne |
| 2FA pro sdílená tajemství | ano, offline 12 h | ano, offline 30 dní | ne |
| místní režim bez služby | ne | ano | ano |
| typické použití | apssh – vzdálený přístup | chat | testy, uzavřená LAN |

Profil jde poskládat i po vrstvách (`Security.custom(...)`); služba může vyžadovat minimum;
uživatel smí profil jen zpřísnit.

### A8.2 Žádosti a politika

Každé příchozí spojení, nové zařízení i nový kontakt je **žádost** (kód `4821`, kdo, odkud, která
aplikace, účel). L6 ji doručí aplikaci jako událost a aplikace odpoví: *povolit* · *zeptat se
uživatele* · *vyžádat 2FA* · *zamítnout*. Mechanismus (kód, háček v přihlášení L3, ověření 2FA
v L5) je v protokolu, rozhodnutí v aplikaci. **ATAP** = volba zařízení, zda smí 2FA přijít přes
službu (výchozí vypnuto). Fáze 2: passkey (WebAuthn) v telefonu.

### A8.3 Dvě patra API a třídy

- **Jednoduché API** (výchozí) nad **pokročilým** (volby transportu, vlastní kanály, datagramy,
  diagnostika cesty).

| Třída | K čemu | Hlavní metody / vlastnosti |
|---|---|---|
| `Security` | volba vrstev bezpečnosti | `Security.strict()`, `.standard()`, `.minimal()`, `.custom(...)` |
| `Client` | vstupní bod | `Client.open(app=…, security=…)`, `.registered`, `.register(email)`, `.devices`, `.contacts`, `.nearby`, `.connect(cíl)`, `.listen()`, `.events()`, `.secret(název)`, `.close()` |
| `Registration` | registrace uživatele | `.code`, `.expires_at`, `.complete(totp)`, `.backup_codes`, `.recovery_key`, `.cancel()` |
| `DevicePairing` | přidání zařízení | `.fingerprint`, `.wait_for_confirmation()`; na počítači `.confirm()`, `.reject()` |
| `Device` | zařízení uživatele | `.name`, `.kind` (počítač / telefon), `.fingerprint`, `.online`, `.remove()` |
| `Nearby` | hledání a párování v LAN | `.start()`, `.found`, `.pair(zařízení)` → `NearbyPairing` (`.code`, `.confirm()`, `.reject()`), `.stop()` |
| `Contact` | přítel | `.address` (e-mail), `.alias` (lokální, volitelný), `.safety_code`, `.verify()`, `.send(…)`, `.connect()`, `.remove()` |
| `Request` | příchozí žádost | `.code`, `.who`, `.purpose`, `.approve()`, `.deny()`, `.require_2fa()`, `.ask_user()` |
| `Connection` | spojení | `.open_stream(název)`, `.open_datagram(název)`, `.path`, `.close()` |
| `Stream` | spolehlivý tok | `.write(data)`, `.read()`, `.close()` |
| `Message` | zpráva (i offline) | `.sender`, `.text` / `.data`, `.sent_at`, `.ack()` |
| `Secret` | sdílené tajemství | `.key`, `.locked`, `.unlock(totp)` |

Události: `NearbyFound`, `MessageReceived`, `RequestReceived`, `ConnectionOpened`,
`ConnectionClosed`, `DeviceAdded`, `ContactChanged`, `SafetyCodeChanged`, `PresenceChanged`,
`RegistrationExpired`.

### A8.4 Ukázky

Python (chat):

```python
import apssh

client = apssh.Client.open(app="chat",
                           security=apssh.Security.standard())   # vrstvy bezpečnosti volí vývojář

if not client.registered:
    reg = client.register(email="jindrich@example.org")
    print("Kód registrace:", reg.code)                # porovnej se stránkou z e-mailu, naskenuj QR
    reg.complete(totp=input("Kód z telefonu: "))      # do 5 minut
    print(reg.recovery_key, reg.backup_codes)         # vytisknout

petr = client.contacts.get("petr@example.org")
petr.send("Ahoj!")                                    # doručí se, i když Petr není online

for event in client.events():                         # nebo: async for event in client.events_async()
    match event:
        case apssh.MessageReceived(message=m):
            print(m.sender, m.text)
            m.ack()
        case apssh.RequestReceived(request=r):
            r.ask_user()                              # nebo r.approve() / r.deny() / r.require_2fa()
```

C++ (vzdálený shell):

```cpp
#include <ithaca/apssh/client.h>

auto client = apssh::Client::open({.app = "apssh",
                                  .security = apssh::Security::strict()});
if (!client) { log(client.error()); return; }        // chyby hodnotou (Result), žádné výjimky

auto conn = client->connect("mac@jindrich");          // schválení a 2FA řeší framework
auto shell = conn->openStream("apssh.shell");
shell->write("ls\n");

while (auto event = client->nextEvent()) {            // z vlákna aplikace, nikdy neblokuje GUI
    if (auto* data = event->as<apssh::StreamData>()) print(data->bytes);
}
```

### A8.5 Jazyky a pravidla API

- **Jádro C++** (`ithaca::apssh`), pod ním **ploché C API** `apssh_c.h` (C11, neprůhledné ukazatele,
  kódy chyb).
- **Verzování (rozhodnutí uživatele):** do 1.0 se API smí měnit; **od 1.0 semver** – menší verze jen
  přidávají, nekompatibilní změna = nová hlavní verze; **C API se stabilním ABI** (jen přibývají
  funkce, struktury jen za neprůhledným ukazatelem), test kompatibility ABI v CI; zastaralé metody
  s varováním aspoň jednu hlavní verzi. Protokol na drátě se verzuje zvlášť (vyjednávání po
  vrstvách, A1).
- **Python:** balíček `apssh` nad C API, stejné třídy v `snake_case`, výjimky
  (`apssh.ApprovalDenied`, `apssh.NotRegistered` …), sync i `asyncio`, typové anotace (S23).
- **C++:** `Result<T>`, události frontou, žádná zpětná volání ze služby do aplikace, nic neblokuje GUI.
- **Jména:** anglicky, celá slova, sloveso pro akci, podstatné jméno pro třídu; jedna třída = jedna
  věc nebo operace.
- **Pro začátečníky:** návod „za 10 minut“ (`docs/api/apssh.md`, Python i C++), ukázky jako testy,
  **falešná služba v procesu** (`apssh.testing.FakeService`), chybové hlášky s radou.

---

# Svisle – řezy (funkce přes vrstvy)

## A9. Řezy R1–R8

### R1 – Registrace uživatele (první zařízení)

1. Aplikace zavolá registraci s **e-mailem** (nebo id) a ukáže **kód registrace** (`7319`).
2. **Relay** pošle na e-mail **jednorázový odkaz** (SMTP).
3. Stránka služby ukáže kód k porovnání; po kliknutí (POST) relay založí v `access-manager`
   uživatele `u_…` a ukáže **QR** pro autentikátor (TOTP).
4. Uživatel QR naskenuje.
5. **Do 5 minut** dokončí registraci první zařízení (TOTP + identita); jinak se vše zneplatní.
6. Spárovaný QR je dál nepřístupný.
7. Zařízení vytvoří **uživatelský klíč identity**; k vytištění **obnovovací klíč a 10 záložních kódů**.

Vrstvy: L6 `Registration` · L5 registrace, e-mail, 5min okno, 2FA · L4 uživatelský klíč, první
seznam zařízení · L2 obal relay · L1 cesta ke službě · L0 identita v čipu.

### R2 – Přidání dalšího zařízení

Nové zařízení vytvoří identitu a ukáže **otisk** → přihlásí se (TOTP) → na **počítači** žádost
s otiskem → porovnání a potvrzení → počítač zapíše zařízení do seznamu podepsaného **uživatelským
klíčem** a doručí mu zprávou zamčená tajemství (počítači i uživatelský klíč, telefonu jen tajemství
jeho aplikací). Telefon se přidá jen přes počítač. USB / QR jako volitelná cesta. Po přidání
relay pošle na **e-mail účtu upozornění „bylo přidáno nové zařízení“** (jméno, třída, kdy, odkud).
**Párovací token (rozhodnutí uživatele):** platí **5 minut**, nese časovou značku, kterou jde
zkontrolovat (podpis klíčem služby), a je **jednorázový – žádné párování nejde přehrát**. Celé
přidání se musí vejít do 5 minut, takže **vypnuté zařízení spárovat nejde**.
**Potvrzení na novém zařízení (rozhodnutí uživatele, zásada E):** nové zařízení přijme uživatelský
klíč a seznam, až uživatel potvrdí, že **kód bezpečnosti na něm = kód na schvalujícím počítači**.
Jinak klíč zahodí. Tím ani napadený relay nepodstrčí novému zařízení cizí účet.

Vrstvy: L6 `DevicePairing` · L5 2FA, doručení přes schránku, rozeslání seznamu · L4 třída
zařízení, podpis seznamu, výběr tajemství · L2 obálky a obalení tajemství · L0 čip.

### R3 – Odebrání, ztráta, obnova

- **Odebrání** z počítače nebo na stránce služby (TOTP) → seznam bez něj, smazání jeho kopií
  tajemství, nabídka rotace.
- **Žádné zařízení po ruce:** přidání na stránce služby (e-mail + TOTP + otisk); tajemství
  i uživatelský klíč jen z **obnovovacího klíče** (pak se pro přátele nic nemění); bez něj nový
  uživatelský klíč (přátelé uvidí změnu kódu) a ztracená data. U `strict` volba služby.
- **Ztráta telefonu:** záložní kódy; bez telefonu i kódů přístup ztracen.

Vrstvy: L6 `Device.remove()` · L5 stránky, 2FA, rozeslání · L4 seznam, rotace, obnova z papíru.

### R4 – Spojení a schválení

`connect(peer, app)` → L1 vybere cestu → L2 apssh obal (identita z L4) → L3 SSH přihlášení →
**háček schválení**: L6 doručí aplikaci `Request` → podle politiky aplikace (apssh: heslo účtu OS
na cíli, B2; jiné aplikace: panel / 2FA) → kanály.

Vrstvy: L6 politika, `Request`, `Connection` · L5 2FA a ATAP · L4 je volající registrovaný
a neodvolaný? · L3 SSH, háček · L2 apssh obal · L1 cesta (napřímo / 443 / proxy).

### R5 – Zprávy (i offline)

`send(peer, app, data)` → L4 seznam zařízení příjemce (i ostatních vlastních) = členové skupiny MLS
→ L2 MLS (šifrování, dopředná bezpečnost) → L5 schránka (TTL 30 dní) → doručení při připojení,
potvrzení. Online
konverzace kanálem L3.

Vrstvy: L6 `Message`, `Contact.send` · L5 schránka · L4 komu · L2 obálky · L1 řídicí spojení.

### R6 – Sdílená tajemství

`secret(app, jméno)` → L4: je v paměti a v offline době? → jinak L5 vydá obalenou kopii až po 2FA
→ L2 rozbalí (čip v L0) → klíč do paměti. Nové tajemství: obalit pro všechna zařízení dané třídy.

Vrstvy: L6 `Secret` · L5 vydání po 2FA · L4 výběr zařízení, offline doba, obnova · L2 obalení.

### R7 – Kontakty (přátelé)

Pozvánka adresou (e-mail přítele) / QR → přijetí → **porovnání kódu bezpečnosti** (otisk uživatelského klíče) →
kontakt. Nové podepsané zařízení přítele → přijmout + upozornit; nový uživatelský klíč přítele →
varování, zprávy stojí. Které aplikace smí kontakt používat, rozhoduje aplikace (chat ano,
vzdálený přístup ne). Skupiny později.

Vrstvy: L6 `Contact`, `SafetyCodeChanged` · L5 pozvánky, rozeslání seznamů · L4 pravidla důvěry.

### R8 – Místní síť: hledání a párování (hlavně chat)

> **On-hold** (2026-12-12) – viz [deferred.md](deferred.md).

„Hledat v okolí“ (jen na pokyn, **2 minuty**) → L0 `discovery` (DNS-SD / mDNS, UDP multicast;
ohlášení jen dočasné id a jméno) → výběr → L2 párování přes **PAKE** (CPace / SPAKE2) → **stejný kód** na obou →
potvrzení → stejný účet = vlastní zařízení, jiný = přítel. **Místní režim bez služby:** párování
a chat i bez účtu a internetu, kontakt platí místně, po registraci se povýší (vlastní zařízení
v místním režimu – otevřená otázka O1). Spárovaní se pak najdou podle **měnícího se
identifikátoru**. Meze: izolace klientů (hotely), firewall (S24). Vzdálený přístup (`strict`)
místní režim nepoužívá.

Vrstvy: L6 `Nearby` · L4 místní identity, povýšení · L2 párovací výměna, měnící se id · L1 napřímo
v LAN · L0 `discovery`.

## A10. Matice vrstvy × řezy

| | R1 registrace | R2 zařízení | R3 ztráta | R4 spojení | R5 zprávy | R6 tajemství | R7 přátelé | R8 LAN |
|---|---|---|---|---|---|---|---|---|
| **L6 API** | `Registration` | `DevicePairing` | `Device.remove` | `Request`, `Connection` | `Message` | `Secret` | `Contact` | `Nearby` |
| **L5 service** | e-mail, QR, 5 min, 2FA | 2FA, doručení | stránky, 2FA | 2FA, ATAP | schránka | vydání po 2FA | pozvánky | – |
| **L4 identity** | uživatelský klíč | podpis seznamu, třída | rotace, obnova | registrován? | komu | výběr, offline | pravidla důvěry | místní identity |
| **L3 session** | – | – | – | SSH, háček | živý kanál | – | – | – |
| **L2 secure** | obal relay | MLS, obalení | – | apssh obal | MLS | obalení | – | PAKE |
| **L1 transport** | ke službě | ke službě | ke službě | napřímo / 443 / proxy | řídicí spojení | ke službě | ke službě | napřímo v LAN |
| **L0 platforma** | čip | čip | – | čip | – | čip | – | discovery |

---

# Část B – aplikace apssh (vzdálený přístup)

## B1. Co aplikace dělá

- Na každém Macu a PC tatáž aplikace **`apssh`** v režimu **volající** a **přijímající**; relace
  končí v nativním shellu (zsh / PowerShell). Platformy: macOS 26, Windows 11.
- Funkce: **shell** a příkazy (SSH `session`), sftp, tunely `-L/-D/-R`, agent; **most**
  (obrazovka s ovládáním, zvuk, schránka); **šifrované disky** (Google Disk, ithaca-drive).
- Kompatibilita: `ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code přes `ProxyCommand apssh call <cíl>`.
- Vzdálený přístup **jen mezi vlastními zařízeními uživatele** (kontakty k němu nemají přístup,
  pokud to politika výslovně nepovolí – výchozí ne).
- **Vestavěný chat** (část C) – volitelný, výchozí vypnutý.

## B2. Politika schválení (nad A8.2, řez R4)

- **Spojení = klíč zařízení + heslo účtu OS na cíli** (rozhodnutí uživatele): volající se přihlásí
  klíčem zařízení ze seznamu (čip) a **heslem uživatelského účtu OS cílového zařízení** – toho,
  který apssh na cíli ukazuje v info bloku (B5). Cíl heslo ověří přes OS (Windows `LogonUser`,
  macOS PAM / Open Directory), **neukládá ho**; heslo jde jen uvnitř apssh obalu. Shell běží pod
  tímto účtem. 3 špatná hesla → blokace 15 min. **Žádná záložní cesta** – účet bez hesla se
  nepřipojí.
- **TOTP z telefonu jen tam, kde se mění důvěra:** registrace a přidání zařízení (přes relay).
  Panel u počítače a ATAP se pro běžné spojení nepoužívají (odloženo).
- **Profil:** shell, příkazy, sftp, `-L`, `-D` zapnuto; `-R`, `-A`, most, ukládání přepisů vypnuto.
  Co profil nepovoluje, SSH odmítne. Relace bez zděděných fd/handle, ve vlastní skupině procesů /
  Job Object, bez oprávnění aplikace.
- **Odkud přijímat** (napřímo): jen důvěryhodné sítě (výchozí; identita sítě = rozsah, prefixy,
  MAC brány) / + VPN / všechna rozhraní.

## B3. Most

- Kanály `apssh.bridge` (řízení, schránka, záloha obrazu) a datagramy apssh media (obraz, zvuk,
  vstup). **Lokální politika** každé strany pro každé zařízení: co dovolím / co si beru; hodnoty
  povolit / zeptat se / zakázat (výchozí obrazovka, zvuk, ovládání *zeptat se*; schránka *zakázat*);
  indikátor na obou stranách, nouzová brzda.
- Obraz: ScreenCaptureKit / Windows.Graphics.Capture, HW H.264/HEVC (VideoToolbox / Media
  Foundation, záloha openh264). Vstup: CGEvent / SendInput (fyzický kód i znak); **mapování kláves
  – sekce v Nastavení, placeholder**. Zvuk: WASAPI loopback (miniaudio), Core Audio process tap /
  ScreenCaptureKit; Opus 10 ms. Schránka: text, RTF/HTML, obrázky; citlivé položky ne.
- V MVP obraz proudem přes TCP; pak apssh media (cíl pod 30 ms v LAN).

## B4. Služba a agenti (i před přihlášením)

| Část | Běží jako | Dělá |
|---|---|---|
| `apssh-svc` | Windows služba / macOS LaunchDaemon | drží apssh protokol (řídicí spojení, naslouchání), spouští agenty, předává spojení |
| agent v relaci | uživatel | GUI, panel, politika, SSH server, shell, most |
| agent plochy | SYSTEM na ploše Winlogon / LoginWindow | jen obraz a vstup na přihlašovací obrazovce a v UAC |

I před přihlášením se spojení ověřuje heslem účtu OS (B2) – apssh ho jen předá OS k ověření
a neukládá; na plochu se uživatel přihlásí sám. Služba
je co nejmenší, **fuzzing apssh obalu je podmínka vydání**; služba ↔ agent jen definované zprávy
s kontrolou identity. Instalace se správcem (pkg / MSI), podepsané.

## B5. GUI

Okno (`ithaca-lib` `view`/`gui`, vzor `ithaca-legacy-wlib/app/gui`), ikona v liště / oznamovací
oblasti. Záložky: Spojení (kanály, **přepis** přes `term` s maskováním při vypnutém ECHO), Historie,
Profil, Zařízení, Most, Disky, **Chat** (je-li zapnutý), Sítě, Služba (stav), Nastavení (port, odkud přijímat, mapování
kláves – placeholder, displej, oprávnění OS). **Info blok** (rozhodnutí uživatele): uživatelský
účet OS zařízení, verze apssh, verze OS a **registrované (známé) adresy** zařízení z relay; totéž vidí vlastní zařízení účtu v seznamu zařízení
(zařízení ho hlásí relay jako metadata), aby volající věděl, heslem kterého účtu se přihlásí.

## B6. Disky (nad řezem R6)

- **Trezor** ve formátu Cryptomator (obsah AES-256-GCM, jména AES-SIV); hlavní klíč = sdílené
  tajemství uživatele `secret("apssh", "vault")` (R6): obalené pro každé zařízení, služba ho vydá po
  TOTP, v paměti, offline 12 h; vytištěný obnovovací klíč.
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
  pozvánka adresou `petr@example.org` nebo QR, porovnání kódu bezpečnosti, nebo **„Přidat přítele
  v okolí“** v LAN (R8) – i bez účtu a bez internetu (místní režim).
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
- Telefony později (chatová aplikace pro iOS / Android nad stejným API). Co chatu v protokolu
  zatím chybí (deferred): skupiny (MLS), dopředná bezpečnost zpráv (double ratchet), push pro
  probouzení telefonů.

---

# Část D – realizace

## D1. ithaca-lib – komponenty podle vrstev

| Vrstva | Komponenta | Co dá | Pod ní |
|---|---|---|---|
| L6 | `ithaca::apssh` (fasáda) | jednoduché API, profily, politika, vlákno služby, C API, Python | L1–L5 |
| L5 | `ithaca::apssh::service` | registrace, přidání zařízení (párovací token), 2FA, známé adresy, veřejné API (`compat`, `realms`), přítomnost, schránka, registr; klientská i serverová role (realmy, sloty, zámek, audit a provozní log, administrace) | L4, L2, L1, `kv` (server) |
| L4 | `ithaca::apssh::identity` (sans-I/O) | zařízení, uživatelský klíč, podepsané seznamy (verze), kontakty a aliasy, tajemství, místní identity | L2, `crypto` |
| L3 | `ithaca::apssh::session` | SSH kanály, přihlášení klíčem zařízení + heslem účtu OS (háček), datagramy (apssh media) | `ssh` (libssh), `osauth`, L2, L1 |
| L2 | `ithaca::apssh::secure` (sans-I/O) | obal relay, apssh obal, otisky (SHA-256, 64 hex), podpis párovacího tokenu, obálky, obalení, klíče médií | `crypto` |
| L1 | `ithaca::apssh::transport` | žebříček cest, WebSocket přes TLS 443 (platný certifikát), řídicí spojení a datové nohy, rámce, keepalive, obnova | `net`, `crypto` (TLS), systémová proxy |
| L0 | `net`, `crypto`, `discovery`, `kv`, `ssh`, `config`, `log`, `osauth` | platforma a cizí knihovny za adaptéry; `config` (rozsah stroj / uživatel), `log` (`ithaca::log`), `osauth` (ověření hesla účtu OS: Windows `LogonUser`, macOS PAM / Open Directory; info o účtu a verzi OS) | OS, HW, 3rd-party |

Aplikační komponenty (`ithaca-lib`, ale **mimo** `ithaca::apssh`): `bridge`, `screen`, `video`,
`input`, `clipboard`, `audio` (most, B3); `term`, `process`, `desktop`, `fsmount`, `clouddrive`,
`gui` (přepis, shell, lišta a služba, disky, okno; dialogy Nastavení · Služba, Registrace, Přidat zařízení, info blok; B4–B6).

`ithaca-lib` je overlay nad HW a OS; změny a nové funkce knihovny jsou povolené. Pravidla codebase
jsou v kap. A1; obecná pravidla knihovny platí (port + adaptér, vrstvy jen dolů, dokumentace
a formáty s verzí, GUI nikdy nečeká, agent = jeden úkol, do `main` jen koordinátor).

## D2. Repozitář a sestavení

```
apssh/
  app/      aplikace apssh (GUI, agenti, služba) – vrstva B
  relay/    nasazení apssh-relay (binárka z ithaca-lib), nginx, Redis, kontejnery; šablony
            administrační konzole (základ: access-manager)
  drive/    ithaca-drive (kontejner)
  docs/     spec, protokoly, stránka
  apssh-run.sh / apssh-run.ps1
```

Protokol (vrstva A) i GUI a síťové moduly žijí v `ithaca-lib` (doplňují se tam); `apssh` repo
obsahuje aplikaci a nasazení služby (rozhodnutí uživatele, segmentace podle A1 a D1). Licence
Apache-2.0. Repo je veřejné → zástupná jména serveru.

## D3. Spiky

S1 schválení uvnitř přihlášení (klik i TOTP) u ssh/git/VS Code · S4 libssh + mbedTLS · S6 apssh obal
(zlaté vektory, fuzzing) · S7 WebSocket přes nginx · S9 Windows libssh + ConPTY · S10 okno ithaca-lib
na Windows · S11 identita v čipu, offload · S13 latence obrazu · S14 vstup · S15 zvuk · S16 služba
a agenti · S17 průchod sítěmi · S12 / S18 / S19 disky · S20 identita v čipu (podpis hashe handshaku) ·
**S21 škálování relay: Redis cluster, pub/sub mezi uzly, směrování druhé nohy, perzistence AOF** ·
**S22 API vrstvy A na referenčním chatu (testovací aplikace v testech knihovny)** · **S23 vazba do Pythonu: nanobind vs. cffi nad C API, asyncio** · **S24 hledání v LAN: DNS-SD na macOS a Windows, multicast, izolace klientů, firewall, PAKE (CPace vs. SPAKE2)** · **S25 MLS: mlspp nad `crypto` (bez OpenSSL) vs. OpenMLS** · S8 hole punching.

## D4. Milníky

- **M1 – MVP:** vrstva A: registrace (e-mail, QR, 5 min), identita v čipu, přidání zařízení,
  žádosti a 2FA, spojení a kanály (SSH), transport napřímo a 443 + proxy, relay z `ithaca-lib`
  s Redisem; vrstva B: apssh na macOS a Windows, shell, sftp, přepis, vzdálená plocha (TCP).
- **M2:** apssh-svc a agenti (před přihlášením, UAC), zvuk, schránka, apssh media (UDP), další cesty
  transportu, zprávy a schránka (R5), mapování kláves.
- **M3:** sdílená tajemství (R6) a disky (trezor, Google Disk, ithaca-drive); kontakty (R7)
  a **vestavěný chat** (vlastní zařízení a přátelé, volby svícení), **hledání a párování v LAN,
  místní režim bez služby**.
- **M4:** passkey (fáze 2), hole punching, škálování relay na víc uzlů v provozu (S21 ověřeno už v M1).

## D5. Otevřené otázky

Viz samostatná sekce **Otevřené otázky** na konci dokumentu.

---

# Část E – model hrozeb

Kdo může útočit, co vidí, co zmůže, co ho zastaví a co zbývá (rozhodnutí uživatele: jedna
kapitola + obrázek na stránce).

**Zásada (rozhodnutí uživatele, 2026-12-12): ovládnutí relay nesmí nic způsobit.** Relay není
kotva důvěry: všechno, co relay drží nebo rozhoduje (účty, tajemství TOTP, sloty, známé adresy,
tokeny), je jen **brána proti cizím**. Důvěru mezi zařízeními nesou jen věci, které relay
nepodvrhne: klíče v čipu, seznamy podepsané uživatelským klíčem, kódy bezpečnosti porovnané
očima, heslo účtu OS na cíli a šifra od konce ke konci. Napadený relay smí ublížit jen
**dostupnosti** (blokovat, zdržet) a vidí **metadata**; nesmí číst obsah, přidat zařízení do účtu
ani se připojit k počítači. Každý nový krok se proti této zásadě kontroluje.

| Útočník | Co vidí | Co zmůže | Co ho zastaví | Zbytkové riziko |
|---|---|---|---|---|
| **Napadený relay** (apssh-relay + Redis, včetně tajemství TOTP) | metadata (kdo, kdy, IP, objem), e-maily, veřejné klíče, obalená tajemství, šifrované zprávy MLS, tajemství TOTP (umí vyrobit kód) | blokovat, zdržet, zahodit zprávy; nabízet staré seznamy | identita v čipu, šifra od konce ke konci, seznamy podepsané uživatelským klíčem, kódy bezpečnosti, MLS | s ukradeným zařízením může předstírat úspěšné 2FA (ATAP) → řeší passkey (fáze 2) |
| **Útočník v LAN** | šifrovaný provoz, ohlášení (dočasné id, jméno) | podvrhnout se do párování, rušit | PAKE s kódem na obou zařízeních, měnící se identifikátory | DoS v LAN |
| **Pozorovatel sítě / inspekce TLS** | jméno relay (SNI), velikosti, časy | nic víc | dvě vnitřní šifry (obal relay, apssh obal) | analýza provozu (kdy a kolik) |
| **Ukradený počítač** (vypnutý / zamčený) | nic | nic bez přihlášení do OS | šifrování disku OS (FileVault / BitLocker – doporučit), klíč v čipu, odvolání | – |
| **Ukradený počítač** (přihlášený) | data relací a chatu v něm, tajemství v paměti (offline doba) | spojit se s vlastními zařízeními uživatele | schválení u cíle / 2FA (telefon nemá), odvolání, rotace hlavního klíče | data, která už byla v paměti |
| **Ukradený telefon** (odemčený) | chat, TOTP | číst chat, potvrzovat 2FA | telefon nepřidá zařízení, nemá uživatelský klíč ani tajemství vzdáleného přístupu; odvolání z počítače | chat do odvolání |
| **Ukradený telefon + počítač** | vše daného uživatele | vše, co uživatel | odvolání na stránce služby **záložním kódem** | do odvolání plný přístup |
| **Malware v počítači** (práva uživatele) | vše, co uživatel | vše, co uživatel | mimo rozsah apssh (ochrana koncového zařízení) | plný přístup uživatele |
| **Malware se správcem** | vše | vše včetně služby | mimo rozsah | – |
| **Napadené úložiště** (Google, ithaca-drive) | šifru, počet a velikosti souborů | smazat, vrátit starou verzi | Cryptomator (obsah i jména), verze a koš | metadata velikostí |
| **Zneužití registrace / spam** | – | zakládat účty, rozesílat pozvánky | limity, ověření e-mailu, „nepřijímat pozvánky“, nejde zjistit existenci účtu | otevřená registrace = stálá péče |

# Otevřené otázky

| # | Otázka | Stav / návrh |
|---|---|---|
| O1 | **Vlastní zařízení v místním režimu:** bez účtu u služby neexistuje „stejný uživatel“, takže v LAN bez služby jde spárovat jen **přítele**, ne vlastní zařízení. | otevřené – možnosti: přijmout jako omezení; nebo „místní uživatel“ = uživatelský klíč vytvořený bez služby a spárování vlastních zařízení kódem v LAN, při registraci se klíč připojí k účtu |
| O2 | **Mapování kláves** – obsah sekce v Nastavení. | placeholder |
| O3 | ~~**Identita v čipu a apssh obal**~~ – rozhodnuto: Noise NN + podpisy čipem (A4). | uzavřeno 2026-12-12 |
| O4 | **Síťová pravidla hostitele** pro relay (UDP, Redis, `access-manager`, SMTP). | ověřit proti `CONTAINER-RULEZ` |
| O5 | ~~Doplnit do `access-manager`~~ – **access-manager se nerozšiřuje** (A7, vazba na access-manager); otevřené zůstávají **záložní kódy** – access-manager je nemá. | při kroku registrace „záložní kódy“ |
| O6 | ~~**Algoritmus uživatelského klíče identity**~~ – rozhodnuto: Ed25519 v softwaru, zamčený dohodovým klíčem čipu (L4). | uzavřeno 2026-12-12 |
| O7 | **Externí bezpečnostní posouzení** protokolu (L2, L4, MLS) a průběžný fuzzing (OSS-Fuzz / libFuzzer). | rozhodne se později, před vydáním |
| O8 | **MLS knihovna:** mlspp s vlastním poskytovatelem kryptografie nad `crypto`, nebo OpenMLS (Rust). | spike S25 |
