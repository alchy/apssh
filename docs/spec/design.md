# apssh – návrh (platný stav)

**apssh = Autumn Partials SSH.** Tento soubor je **zadání pro stavbu** – jen platný stav. Co je
záměrně odložené, je v [deferred.md](deferred.md); starší verze jen v historii gitu. Přehledová stránka v obrázcích je [`docs/architektura.html`](../architektura.html),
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
- **Navrženo i pro telefony** (iOS, Android); první implementace aplikace macOS a Windows; jádro
  `ithaca-lib` se staví i pro Linux, ale jen pro relay (aplikace pro Linux je odložená).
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
 L1  transport        trubka bajtů: napřímo, WebSocket 443, CONNECT; rámce, keepalive
 ──────────────────────────────────────────────────────────────────────────────────────────────
 L0  platforma        net · crypto (čip, offload) · discovery · config · log · osauth · systémová proxy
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
  , která jádro volá přes Python vazby `ithaca-lib`. Žádná
   logika protokolu není dvakrát.
5. **Schémata a verze:** každá vrstva má vlastní číslo verze a vyjednává ho; formáty na drátě
   v `docs/protocols/` (CBOR, generované kodeky); změna L5 nesahá na L2. **Názvy polí vždy
   celými slovy, žádné zkratky** (`version`, ne `v`) – platí pro CBOR na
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
| systémová proxy | nastavení proxy, PAC/WPAD, ověření přes OS (NTLM/Kerberos) | CFNetwork · WinHTTP/SSPI |
| `config` | adresář konfigurace podle konvence ithaca-legacy (`ithaca::configDir()`), **jednotně pro macOS i Windows**, rozsah uživatele – viz pod tabulkou | Known Folders · Foundation |
| `osauth` | ověření hesla účtu OS (Windows `LogonUser`, macOS PAM / Open Directory), spuštění procesu pod účtem, info o účtu a verzi OS | Win32 · PAM |
| `log` | logovací subsystém `ithaca::log` z ithaca-legacy (`sdk/util/log.h`): úrovně, kanály podle komponent, soubor s rotací v adresáři konfigurace (`openAppLog`), černá skříňka; **klient loguje vše** (do profilu uživatele), nikdy tajemství, tokeny ani kódy | – |

**Kam se co ukládá (`config`, jednotně na macOS i Windows):** jedno pravidlo a **stejný podstrom
`.ithaca-config/apssh/`** na obou systémech; liší se jen kořen podle OS, stejně jako `configDir()`
v ithaca-legacy (vytvořit, ověřit zápisem, atomický zápis `.tmp` + přejmenování, odchylku hlásit
v logu a UI).

Vše je v **rozsahu uživatele** – apssh běží pod účtem přihlášeného uživatele (B4):

| Windows | macOS | Co tam je |
|---|---|---|
| `%LOCALAPPDATA%\.ithaca-config\apssh\` | `~/Library/Application Support/.ithaca-config/apssh/` | `device.json` (profil zařízení), `user_key.wrapped`, `device_list.cbor`, nastavení GUI a karet, log |

- **Windows `%LOCALAPPDATA%`, ne `%APPDATA%`** (jediná odchylka od ithaca-legacy): `%APPDATA%`
  (Roaming) se v doménách synchronizuje mezi počítači – identita zařízení musí zůstat na jednom
  stroji. Registrace ani nic jiného nepotřebuje práva správce.
- **`device.json` má na obou systémech stejný formát** (plochý JSON jako `state.json`
  v ithaca-legacy): `device_id`, `name`, `device_class`, `signing_key_ref` (podpisový klíč),
  `key_agreement_key_ref` (dohodový klíč), `os_account`, `relay`, `realm` (vybraný v kroku 3),
  `service_key` a `token_signing_key` (veřejné klíče relay z `compat`), `role` (`client` ·
  `server` · `both`), `registration_state`
  (`unregistered` · `registering` · `adding` · `registered`), `user_id` (po registraci),
  `highest_device_list_version` (ochrana proti vrácení starého seznamu). Jediné pole závislé na OS
  jsou hodnoty `signing_key_ref` a `key_agreement_key_ref` (název klíče v CNG / TPM; na macOS
  `dataRepresentation` klíče Secure Enclave uložená v profilu – ověří S11); soukromý klíč
  v souboru nikdy není.
- **`os_account`** = účet OS, pod kterým apssh běží; každý uživatel OS na počítači má vlastní
  profil a vlastní identitu zařízení.
- `user_key.wrapped` = uživatelský klíč zamčený dohodovým klíčem čipu; `device_list.cbor` =
  poslední podepsaný seznam zařízení.
- Záložní umístění `~/.ithaca-config` jako v ithaca-legacy; když nejde zapsat, apssh to ohlásí
  v logu a v UI.

`ithaca-lib` je overlay nad HW a OS – kryptografie a síť se mohou přesunout do čipu / systému bez
změny vrstev nad ní.

## A3. L1 – transport (`apssh::transport`)

**Co dělá:** spolehlivou trubku bajtů (`Link`) a nespolehlivou (`DatagramLink`) k protějšku nebo ke
službě; nic neví o identitě ani obsahu.

| # | Cesta | Kdy |
|---|---|---|
| 1 | napřímo TCP (+ UDP) na port protokolu (výchozí 2022) | **po MVP** (deferred) – bez hledání v LAN nikdo nezná adresu |
| 2 | služba: WebSocket přes TLS :443 | běžné sítě |
| 3 | služba přes HTTP proxy: `CONNECT :443` | firemní sítě |
| 4 | tunel v HTTP/2–3 (RFC 8441, MASQUE) | po MVP |
| 5 | hole punching (napřímo přes NAT, s pádem na službu) | M4 |

- Zkouší souběžně, drží první funkční, na pozadí hledá lepší (`Dialer`). **MVP: jen cesty 2 a 3**
  (přes relay); `Listener` pro port 2022 přijde s přímou cestou po MVP.
- **Inspekce TLS po cestě nevadí:** vnější TLS je jen dopravní obal, systémová důvěra, bez
  pinování; důvěra stojí na identitách v L2. Skutečné HTTPS / WebSocket, nic se nepřestrojuje.
- **Ověření TLS přes OS** (Windows `CertGetCertificateChain`, macOS `SecTrustEvaluateWithError`),
  ne přes vlastní úložiště mbedTLS – firemní CA pro inspekci jsou jen v úložišti OS.
- **Relay musí mít TLS s platným veřejným certifikátem** – minimálně od bezplatné certifikační
  autority (Let's Encrypt, obnova přes ACME); self-signed se nepřijímá, klient ověřuje systémovou
  důvěrou. Proto adresa relay je v praxi FQDN; IP jen s veřejně platným certifikátem na tu IP.
- Malé rámce, keepalive. Po výpadku **nový handshake** obalu relay (žádná obnova relace tokenem).
- **Výpadek sítě = opakování (retries):** řídicí spojení se znovu navazuje **stále**, s rostoucí
  prodlevou 1 → 2 → 4 … nejvýš 30 s (s náhodnou odchylkou), a při změně sítě hned. Spojení
  k zařízení (shell, příkaz, sftp, tunel, obrazovka) při výpadku skončí jako u `ssh`; klient
  nabídne **Připojit znovu** (heslo účtu pokaždé, B2), sftp v okně Soubory naváže od `.part`,
  tunely a obrazovka se otevřou znovu.
- Formát `docs/protocols/apssh-tunnel.md`.

## A4. L2 – secure (`apssh::secure`, sans-I/O)

**Co dělá:** všechny kryptografické konstrukce protokolu na jednom místě (snadné posouzení
a fuzzing); nic jiného.

- **Obal relay** – kdo smí na službu: handshake s identitou zařízení (vůči `apssh-relay`).
  **Konstrukce: Noise NK + podpis čipem.** (1) Zařízení zná
  veřejný klíč relay (X25519) z `compat` (krok 2), uložený v `device.json`. (2) Handshake Noise NK:
  zařízení jen s jednorázovým klíčem (čip X25519 neumí), relay se prokáže svým klíčem. (3) Uvnitř
  zařízení pošle veřejný klíč a **podpis hashe handshaku klíčem v čipu** (ECDSA P-256); relay
  ověří → ví, které zařízení to je. Obal relay je jen brána (zásada E), důvěru mezi zařízeními
  nenese. Sada: `Noise_NK_25519_ChaChaPoly_SHA256`.
- **apssh obal** – šifra od konce ke konci mezi dvěma zařízeními; prolog `apssh/1` + id zařízení;
  neznámá / odvolaná identita (rozhodne L4) → zavřít bez odpovědi.
  **Konstrukce: Noise NN + podpisy čipem na obou stranách.**
  (1) Handshake Noise NN – obě strany jen s jednorázovými klíči (čip X25519 neumí). (2) Každá
  strana pošle veřejný klíč a **podpis hashe handshaku klíčem v čipu** (ECDSA P-256). (3) Každá
  ověří, že klíč protějšku je v **seznamu zařízení podepsaném uživatelským klíčem** (L4) – tady
  vzniká důvěra, relay ji nepodvrhne. (4) Prolog `apssh/1` + obě id zařízení. Stejný kód jako
  obal relay (liší se, kdo podepisuje). Sada: `Noise_NN_25519_ChaChaPoly_SHA256`. Spike S20 jen
  ověří podpis čipem na obou platformách.
- **Přesné podpisy handshaku (oba obaly):** `podpis = ECDSA-P256-SHA256(kontext ‖ role ‖ h)`,
  kde `kontext` = `apssh/1 relay` nebo `apssh/1 e2e` (ASCII), `role` = `init` nebo `resp`,
  `h` = hash handshaku Noise; podpis **surový r‖s, 64 B**. Stejný klíč čipu tak nikdy nepodepíše
  totéž pro dva účely. **Kontroly:** protějšek ≠ já (jinak zavřít – obrana proti odrazu vlastního
  podpisu); volající ověří, že protějšek = požadované `target_device_id`; obě id jsou v prologu.
- **Verze protokolu od konce ke konci:** verze je součástí prologu (`apssh/1`); protějšky si
  podporované verze vymění **uvnitř** apssh obalu a obě ověří, že vyjednaná = nejvyšší společná
  (vyjednání přes relay se nedá snížit).
- **Párování v LAN krátkým kódem – standardní PAKE**: **CPace** (doporučení
  CFRG), záloha **SPAKE2** (RFC 9382) – protokoly navržené pro „dvě zařízení + krátký kód“, s důkazy
  bezpečnosti; ověření zlatými vektory z RFC. Pro uživatele stejné: oba vidí kód (6 číslic /
  4 emoji), porovnají a potvrdí. Výběr mezi CPace a SPAKE2 ve spiku S24.
- **Zprávy – MLS** (RFC 9420) místo vlastních obálek: standard IETF pro
  šifrované zprávy mezi více zařízeními, s **dopřednou bezpečností** a obnovou po kompromitaci;
  konverzace = skupina MLS (1:1 přítel = všechna zařízení obou; vlastní zařízení = skupina
  uživatele); **skupiny přátel** pak jsou jen další použití (dřív odložené). Služba (L5) je
  „delivery service“ MLS: schránka a úložiště key packages. Knihovna **mlspp** (Cisco, C++, BSD-2) –
  **pozor:** její kryptografie stojí na OpenSSL; spike S25 rozhodne mezi vlastním poskytovatelem
  kryptografie pro mlspp nad portem `crypto` (PSA, bez OpenSSL) a OpenMLS (Rust, MIT, vazba přes C).
  Identita v MLS = identita zařízení podepsaná uživatelským klíčem (L4).
- **Otisky klíčů (vždy aspoň 64 znaků ASCII):** otisk = **SHA-256** nad
  kanonickým tvarem veřejného klíče s předponou podle druhu (`apssh-device/1`, `apssh-user/1`,
  `apssh-service/1`) – stejné bajty klíče tak nedají stejný otisk v jiné roli. Zobrazení:
  **64 hex znaků** (0–9, A–F), ve **16 skupinách po 4**, 4 řádky po 4 skupinách; porovnává se
  vždy celý. Platí pro otisk zařízení (= id zařízení), **kód bezpečnosti** (otisk uživatelského
  klíče) i otisk klíče služby. Zkrácený tvar (`3F9A…0C21`) jen jako popisek v seznamech, nikdy
  k porovnání. **Přesné bajty:** `SHA-256(role ‖ 0x00 ‖ klíč)`,
  role ASCII bez ukončení; klíč: P-256 čipu nekomprimovaný SEC1 (65 B), Ed25519 a X25519 surový
  (32 B). Zlaté vektory v `docs/protocols/`.
- **Obalení tajemství** – pro identitu zařízení: jednorázový klíč P-256 odesílatele + **dohodový
  klíč** příjemce (ECDH), HKDF-SHA256 s `info = "apssh-wrap/1" ‖ user_id ‖ device_id příjemce ‖
  účel`, AES-256-GCM. Obaluje se **jen** na dohodový klíč, jehož `key_agreement_signature`
  odesílatel ověřil podpisovým klíčem příjemce (L4).
- **Klíče médií** – HKDF z apssh obalu pro datagramy L3 (explicitní nonce, okno proti přehrání).
- Formát `docs/protocols/apssh-protocol.md`; zlaté vektory; **fuzzing je podmínka vydání**.

## A5. L3 – session (`apssh::session`)

**Co dělá:** kanály nad zabezpečenou trubkou.

- **SSH** (libssh nad mbedTLS) uvnitř apssh obalu: identitu volajícího už prokázal apssh obal
  (L2), SSH ji převezme; v SSH je jen **keyboard-interactive – heslo účtu OS na cíli** (háček,
  ověří `osauth`). Čip se do libssh nezapojuje. Multiplex kanálů.
- **Kanály:** proud (SSH kanál), požadavek/odpověď, **datagram** (apssh media: tenký UDP protokol
  – FEC Reed-Solomon, bez opakování, řízení toku podle zpoždění; záloha proud). Typ kanálu je ve
  jmenném prostoru aplikace (`apssh.shell`, `chat.messages`, …); standardní SSH kanály
  (`session`, `direct-tcpip`, sftp) zůstávají pro aplikace, které je chtějí.
- Formát `docs/protocols/apssh-media.md`.

## A6. L4 – identity (`apssh::identity`, sans-I/O)

**Co dělá:** komu se věří. Žádná síť – úložiště přes port `IdentityStore`.

- **Zařízení:** identita v čipu (L0), **dva klíče P-256 v čipu**: **podpisový** = identita (id, otisk, podpisy handshaků obou obalů) a **dohodový** (jen k odemčení tajemství zamčených pro toto zařízení, např. uživatelského klíče); dohodový je podepsaný podpisovým a v seznamu zařízení jsou oba; uživatel porovnává jen otisk podpisového; **vzniká po instalaci** (první start služby, ještě před registrací – potřebuje ji i místní režim) spolu s **profilem zařízení** (id, jméno, třída, odkaz na klíč v čipu, adresa služby, stav registrace; umístění viz L0 `config`), id = otisk veřejného klíče; **třída zařízení**: počítač
  (hlavní – drží uživatelský klíč, potvrzuje a odvolává zařízení) / telefon (vedlejší – přidá se jen
  potvrzením na počítači, sám nepotvrzuje, dostane jen tajemství svých aplikací).
- **Uživatelský klíč identity:** podpisový klíč uživatele (sdílené tajemství jen na počítačích);
  podepisuje **seznam zařízení**; jeho otisk = **kód bezpečnosti** (přidáním zařízení se nemění).
  **Ed25519 v softwaru**; na disku jen **zamčený dohodovým
  klíčem čipu** daného zařízení – bez čipu ho nikdo neotevře.
- **Seznam zařízení – přesný tvar:** **deterministické CBOR**
  (RFC 8949 §4.2.1, vždy stejné bajty; v Pythonu ověřit zlatými vektory) `{version,
  previous_list_hash, user_id, realm, issued_at, devices: [{device_id,
  name, device_class, signing_key, key_agreement_key, key_agreement_signature, added_at}]}`
  + podpis Ed25519 uživatelským klíčem nad těmito bajty. `version` = verze seznamu (jen roste),
  `previous_list_hash` = SHA-256 bajtů předchozí verze (řetěz, první seznam 32 nul),
  `key_agreement_signature` = `ECDSA-P256-SHA256("apssh-ka/1" ‖ device_id ‖ key_agreement_key)`
  podpisovým klíčem čipu. **Obal:** CBOR pole `[list_bytes, signature]` – podpis se ověřuje nad
  přijatými bajty, **nikdy se nekóduje znovu**; pole `devices` seřazené podle `device_id`.
- **Pravidla přijetí seznamu:** vyšší `version` s platným podpisem a navazujícím
  `previous_list_hash` → přijmout; **stejná `version` jen se shodnými bajty** (jinak rozdvojení →
  varování v UI, nic se nemění); nižší → odmítnout. Proti zadržení a vrácení seznamu relayem:
  zařízení si **uvnitř apssh obalu vymění `(version, hash)`** a novější seznam si předají přímo;
  `hello` nese aktuální seznam zařízení a relay převezme vyšší platný (i po obnově Redisu ze
  zálohy). Při schválení přidání schvalující počítač **ověří `key_agreement_signature`**
  podpisovým klíčem, jehož otisk uživatel porovnal, a **sám** ze svého seznamu určí, které
  zařízení se nahrazuje (údaj od relay je jen nápověda). Uživatelský klíč je odemčený jen po
  dobu schvalování / podpisu, pak se z paměti smaže.
- **Kontakty:** uživatelský klíč přítele + jeho podepsaný seznam; pravidla: podepsané nové
  zařízení přítele → přijmout + upozornit; nový uživatelský klíč přítele → varování, zprávy stojí
  do nového ověření. Kontakt drží **uživatelský klíč a e-mail** přítele (e-mail = jeho adresa);
  uživatel si k němu smí dát **vlastní lokální alias** (vidí ho jen on, přítel ani služba ne).
- **Sdílená tajemství:** obalené kopie pro každé zařízení (konstrukce v L2), jmenný prostor podle
  aplikace, třída zařízení, offline doba (výchozí 12 h, `standard` 30 dní). Obnovovací klíč je
  odložený (deferred).
- **Místní identity** (místní režim bez služby): kontakt platí místně; povýšení na účet = vazba
  podepsaná oběma zařízeními.
- Formát `docs/protocols/apssh-registry.md` (seznamy, obalená tajemství).

## A7. L5 – service (`apssh::service`)

**Co dělá:** rozhovor zařízení se službou po **řídicím spojení** (jedno na zařízení) a serverová
role téže logiky.

- **Služba a adresy:** relay nese jeden nebo více **realmů** (po instalaci realm `apssh`), adresy
  – **adresa uživatele = jeho e-mail**: pod ním se registruje, podle něj
  ho přítel najde a v chatu ho vidí; uvnitř systému je účet vedený pod neměnným `u_…` (změna
  e-mailu = přepis jedné vazby v relay). Federace později. Konfigurace po instalaci jde **po krocích**:
  1. zadá se **adresa relay** (FQDN nebo IP, volitelně port, výchozí 443; předvyplněná, MSI / pkg ji
     umí převzít jako parametr instalace);
  2. **„Použít“ = test:** spojení na relay a dotaz na verzi – **veřejné API** bez přihlášení
     `GET /apssh/v1/compat?client_version=<verze>`; **o kompatibilitě rozhoduje relay** (pravidlo:
     verze vydání klienta ≥ `minimum_client_version` z konfigurace relay, výchozí = hlavní a menší
     verze relay); odpověď nese verzi relay, minimální verzi klienta a **celé veřejné klíče
     služby**: `service_key` (X25519, handshake obalu relay) a `token_signing_key` (Ed25519, podpis
     párovacích tokenů) – oba z konfigurace relay, v MVP bez rotace; klient ukáže **otisk
     `service_key`** (`apssh-service/1`) a MSI / pkg ho umí převzít jako parametr instalace –
     pak ho jen porovná (proxy s inspekcí TLS ho nepodstrčí);
  3. když verze projde, klient požádá o **seznam realmů**: `GET /apssh/v1/realms` → které realmy
     relay nese, **jaká je v nich kapacita** (sloty: celkem / volné) a zda jsou zamčené; uživatel realm vybere
     (instalace ho umí předvybrat). Spolu s realmem uživatel volí **Zaregistrovat** nebo **Přidat
     k mému účtu**. **Registrace jen do volného slotu:** pro registraci jdou vybrat jen nezamčené
     realmy s volným slotem; **když žádný není, nelze pokračovat**. Pro přidání zařízení jde
     vybrat i plný nebo zamčený realm (označený „jen pro přidání zařízení“). Slot definitivně
     přidělí relay až po kódu z telefonu (R1).
  - **Kapacita realmu:** po instalaci **256 slotů** v každém realmu; mění je **správce relay
    v administraci** (MVP). **Slot = uživatelský účet**: kdo už v realmu
    účet má, jen **přidává další zařízení** – slot nebere a plný ani zamčený realm mu nevadí.
  - **Zamčení realmu:** relay umí realm **uzamknout pro nové registrace** (`locked`), nastavuje
    správce v administraci (MVP); zamčený realm se v nabídce ukáže, ale vybrat nejde – jako plný.
  - **Nové realmy** zakládá správce v **konfiguraci relay** (jméno, sloty); konzole mění jen sloty
    a zámek.
  - **Klient rozliší příčinu** a chybu oznámí podle ní: nekompatibilní verze (aktualizovat) ·
    nedostupný relay / neplatný certifikát · žádný realm s volným slotem (nelze pokračovat).
  - Adresa relay, vybraný realm a klíče služby se ukládají do profilu zařízení; každý krok
    se loguje (L0 `log`). Změna relay nebo realmu = nová registrace; místní kontakty zůstávají.
- **Uživatel** = účet svázaný s **e-mailem** (neměnné interní `u_…`); druhý faktor TOTP v relay.
  E-mail se ukládá malými písmeny a je **jedinečný v realmu**. **Registrace otevřená všem**
  (rozsah se nepředpokládá velký): ověření e-mailu, limity, služba neprozradí existenci účtu,
  smazání účtu smaže registr, schránku, obalená tajemství i data na ithaca-drive; logy metadat
  30 dní. Nová registrace téhož e-mailu nahradí rozpracovanou (stará → `expired`).
- **Limity (Redis `INCR` + TTL):** registrace a přidání zařízení 5 za hodinu na IP a 3 za hodinu
  na e-mail; `compat` a `realms` 60 za minutu na IP; neregistrované řídicí spojení nejvýš 35 minut.
- **2FA:** ověření TOTP v relay (logika z access-manageru: okno ±1 = 30 s, ochrana proti
  opakovanému použití kódu, omezování pokusů). **3 špatné kódy → blokace 15 minut** na danou
  registraci / žádost a na dvojici účet × žádající zařízení (resp. IP u registrace) – **nikdy jen
  na e-mail**, aby cizí člověk se znalostí e-mailu nezablokoval vlastníka; ověření adresy má
  vlastní počítadlo. TOTP **nic nešifruje** – otevírá bránu; tajemství TOTP se na
  zařízení nekopíruje. Záložní kódy a obnova jsou odložené (deferred).
- **access-manager je základ apssh-relay:** kód access-manageru
  ([alchy/access-manager](https://github.com/alchy/access-manager)) se převezme jako **předloha
  a rozšíří** o funkce relay; samostatný kontejner access-manager pro apssh odpadá. Relay tak sám
  drží uživatele `u_…`, tajemství TOTP (zakládání, ověření, anti-replay, omezování pokusů, platnost
  párovacího QR), auditní stopu a provozní log a webovou konzoli správce (přihlášení dvěma kódy) –
  vše podle zvyklostí access-manageru. **Jazyk:** Python (z access-manageru); jádro protokolu
  volá z `ithaca-lib` přes Python vazby. **Úložiště:** vše v **Redisu** – i účty a tajemství TOTP
  (souborové úložiště access-manageru se nepřebírá). **Tajemství TOTP jsou v Redisu šifrovaná**
  (AES-256-GCM, klíč z env souboru relay, AAD = `user_id`) – výpis Redisu ani záloha sama nestačí.
- **Cesty (URL):** `/apssh/v1/compat`, `/apssh/v1/realms`, `/apssh/v1/control` (řídicí spojení,
  WebSocket), `/apssh/v1/leg/<uzel>` (datová noha; `session_token` jde **v prvním rámci**, ne
  v URL; `<uzel>` jen z pevného seznamu `map` v nginx), `/reg/<token>` (registrační stránka;
  nginx pro `/reg` loguje bez cesty – tokeny nikdy v logu); konzole správce na vlastním portu jen na `127.0.0.1` hostu (správce přes SSH tunel).
- **Registrační stránka a e-mail:** stránky `/reg` generuje relay (QR knihovnou v Pythonu, jazyk
  CS/EN podle `Accept-Language`); e-mail posílá relay přes SMTP z konfigurace (host, STARTTLS,
  přihlášení, odesílatel). Chyba odeslání → audit a hláška klientovi „e-mail se nepodařilo
  odeslat“.
- **Známé adresy zařízení:** relay si u každého zařízení pamatuje adresy, ze kterých se
  připojilo (IPv4 přesně, IPv6 jako prefix /64). První známá adresa = ta, ze které prošel kód
  z telefonu při registraci nebo přidání. Řídicí spojení z **nové adresy** → relay chce **kód
  z telefonu** (`address_verify`); po ověření adresu přidá ke známým, bez kódu zařízení nepustí dál.
  Pravidlo je vlastnost realmu (konfigurace), pro realm `apssh` zapnuté. Platí **i pro cíl**:
  změna adresy cílového počítače je podezřelá, takže cíl z nové adresy zůstane nedostupný, dokud
  někdo kód nezadá **na něm** (záměr, ne chyba).
- **Přítomnost (soukromá):** online jen tomu, komu uživatel dovolil, pro každou aplikaci zvlášť;
  „offline“ a „skrytý“ vypadají stejně.
- **Schránka zpráv** (delivery service MLS): TTL 30 dní, strop velikosti, potvrzení doručení,
  úložiště key packages MLS. Velká data ne – aplikace má vlastní úložiště.
- **Registr:** podepsané seznamy zařízení, obalená tajemství (vydání až po 2FA podle profilu),
  pozvánky a kontakty.
- **Serverová role – `apssh-relay`:** Python na základu access-manageru, jádro protokolu
  z `ithaca-lib` (Linux, kontejner); **bezstavové uzly** za nginx, veškerý stav v **Redisu**
  (jediná databáze): trvalý registr s AOF + RDB
  (`appendfsync always`), dočasné s TTL (přítomnost, umístění řídicích spojení, okna registrace,
  žádosti, limity), schránka (Streams), směrování mezi uzly přes pub/sub (druhá noha spojení na
  uzel prvního s jednorázovým tokenem); **bez clusteru** (transakce přes víc klíčů: slot, účet,
  e-mail, zařízení). **MVP: jedna instance Redisu na hostu** (unixový soket, AOF + RDB, zálohy
  mimo server); **replika + Sentinel** přijdou s během na víc hostech (M4, S21). Media relay
  (UDP) po MVP.
- **nginx:** ukončí TLS; adresu klienta předá v `X-Real-IP` (`$remote_addr`, jeden skok) spolu
  s tajnou hlavičkou `X-Apssh-Proxy`; relay adrese věří **jen s platnou tajnou hlavičkou**, jinak
  požadavek odmítne (v kontejneru s `pasta` vypadá každý místní klient jako adresa hostu, podle
  adresy se nginx poznat nedá). Datovou nohu směruje podle `<uzel>` v cestě na uzel, který drží
  první nohu.
- **Datová noha:** bez obalu relay – stačí **jednorázový `session_token`** (platnost 30 s,
  vázaný na spojení); uvnitř nohy rovnou apssh obal, který teprve prokáže zařízení. Noha má
  keepalive (kratší než `proxy_read_timeout`).
- **Provoz Redisu:**
  - **zálohy mimo server:** snímky RDB každou hodinu, 30 dní zpět, **šifrované** (obsahují e-maily
    a veřejné klíče; tajemství jsou i tak jen obalená); pravidelná zkouška obnovy;
  - **paměť:** odhad registr ~ jednotky kB na uživatele, schránka až MB na zařízení (30 dní);
    **strop schránky na zařízení** hlídá kód relay (nejstarší se zahodí s upozorněním
    odesílateli); `maxmemory-policy noeviction` – Redis **nic nevyřazuje** (jinak by zmizely
    limity a blokace), při 80 % paměti alarm správci.
- **Nasazení na cílový host – všechna pravidla `CONTAINER-RULEZ`** (výklad pravidlo po pravidlu
  je v repu workbench, `docs/security.md`; platí všechna, výjimka jen písemně):
  - **Kontejnery a účty (HST-4):** `apssh-relay` (uzly, šablona jednotky `apssh-relay@<uzel>`,
    jeden obraz) pod účtem `apssh-relay`; `apssh-redis` pod účtem `apssh-redis`. Rootless podman,
    nepřekrývající se subuid/subgid (HST-2), linger (HST-3).
  - **Obraz (IMG):** základ `python:3.12-slim` – relay i Redis (`redis-server` z balíčků
    distribuce); jádro `ithaca-lib` pro Linux zabalené v obrazu relay; uživatel uid 1000;
    setuid/setgid odstraněné; `HEALTHCHECK` (relay `/healthz`, Redis `PING` přes soket);
    v obrazu žádná konfigurace, data ani tajemství; uvnitř poslouchá na `0.0.0.0`.
  - **Build (BLD):** jako účet služby, `--format docker`, skripty
    `deploy/container-build-apssh-relay.sh` a `…-apssh-redis.sh`.
  - **Běh (RUN):** každý parametr ve `/usr/local/bin/apssh-relay-container` a
    `/usr/local/bin/apssh-redis-container` (výchozí → env → přepínač, `--help`); `podman rm -f`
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
  - **Proxy (PXY):** TLS jen v nginx; `X-Apssh-Proxy` nginx **přepisuje** v každé `location`
    (i WebSocket a `/reg`) a nikdy ji neloguje; `X-Forwarded-Proto $scheme`; adresa klienta viz nginx výše;
    vlastní jméno hostu (bez podcesty); bezpečnostní hlavičky na úrovni serveru s `always`, žádné
    `add_header` v `location`; `client_max_body_size 64k` (JSON API; WebSocket se netýká);
    `limit_req` na registraci, přidání zařízení a ověření adresy (vedle limitů v Redisu);
    WebSocket: `Upgrade`, `proxy_read_timeout 1h` (řídicí spojení má keepalive).
  - **Logy (LOG):** `--log-driver k8s-file` do `$HOME/logs` účtu; audit v Redis Streams (TTL 30
    dní); případné souborové logy rotují po 10 MiB.
  - **systemd (SVC):** jednotky `0644`; `network-online`, `Requires`/`After user@<uid>`;
    `User`/`Group`, `HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `PATH`; bez
    `NoNewPrivileges`; `RestrictSUIDSGID=yes`, `Delegate=yes`; `--cgroup-manager cgroupfs`;
    restart při chybě po 5 s, `TimeoutStopSec=30`, `ExecStopPost podman rm -f`;
    `SuccessExitStatus=143`.
  - **Tajemství (CFG):** klíč služby, klíč pro podpis tokenů, heslo SMTP, tajná hlavička proxy,
    heslo Redisu, klíč pro šifrování TOTP – jen v env souborech `0600` účtu (povinné, bez `-`), do kontejneru **jménem**
    (`--env NAME`); nikdy na příkazové řádce, v obrazu ani v gitu; chybějící proměnná = start
    selže s jejím jménem.
  - **Host (HST):** jeden idempotentní `deploy/container-install-apssh-relay.sh`; nginx `nginx -t`,
    povolené a běžící jednotky, zdravé kontejnery; obraz musí existovat před startem jednotky.
  - **SELinux (SEL):** data Redisu `:Z` (jen jeho), adresář `ipc/` `:z` (sdílený), stejné
    písmeno pro stejný adresář všude.
  - **Neplatí:** SEG-1…4 (relay nemá úložiště vzorků ani jejich parser).
  - **Po MVP:** media relay (UDP) musí naslouchat na veřejné adrese – odchylka od RUN-5 se
    rozhodne a zapíše s ním.
- **Logy relay:** relay loguje vše – kdo se připojil, odkud, čím, s jakým výsledkem; logování
  převzaté z access-manageru (`log.py`, `audit.py`) a rozšířené:
  - **provozní log** procesu – JSON na řádek, běžný provoz `stdout`, potíže `stderr`; jen to, co
    nastane dřív, než je znám realm (veřejné API `compat`, chybný handshake, neznámý realm);
  - **auditní stopa realmu** – jedna událost na řádek: `connect`, `disconnect`, `register`,
    `account_created`, `device_add`, `device_added`, `new_address`, `session_open`,
    `session_close`, `admin_login`, `admin_logout`, `write` (změna správcem); pole `kind`, `time`
    (UTC), `device_id`, `user_id`, `client_address`, `node`, `outcome`;
    **je-li znám realm, jde událost do auditu a nikam jinam**; retence 30 dní;
  - nikdy tajemství, tokeny, kódy ani klíče; e-mail zkráceně; délka hodnoty max. 256 znaků.
  - Úložiště: audit v Redis Streams po dnech (`audit:{realm}:RRRR-MM-DD`, TTL 30 dní) –
    uzly jsou bezstavové a konzole čte jedno místo; provozní log jde i do omezeného streamu
    (posledních N řádků na uzel).
- **Administrační rozhraní relay** podle konzole access-manageru:
  webová konzole; **MVP: čtení logů** (audit po pohledech: připojení, registrace, správci, vše;
  provozní log) **a správa realmů** – počet slotů (výchozí 256) a zamčení realmu pro nové
  registrace nastavuje správce (každá změna je v auditu); přihlášení účtem **`relay-admin` v realmu
  `apssh`** (dva kódy TOTP z po sobě jdoucích oken, logika access-manageru); účet založí správce
  při instalaci příkazem relay (CLI); relace jen v paměti, časy v UTC, CS/EN; přihlášení
  i odhlášení správce jsou v auditu.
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
v L5) je v protokolu, rozhodnutí v aplikaci. Fáze 2: passkey (WebAuthn) v telefonu.

### A8.3 Dvě patra API a třídy

- **Jednoduché API** (výchozí) nad **pokročilým** (volby transportu, vlastní kanály, datagramy,
  diagnostika cesty).

| Třída | K čemu | Hlavní metody / vlastnosti |
|---|---|---|
| `Security` | volba vrstev bezpečnosti | `Security.strict()`, `.standard()`, `.minimal()`, `.custom(...)` |
| `Client` | vstupní bod | `Client.open(app=…, security=…)`, `.registered`, `.register(email)`, `.add_to_account(email)` → `DevicePairing`, `.verify_address(totp)`, `.devices`, `.contacts`, `.nearby`, `.connect(cíl)`, `.listen()`, `.events()`, `.secret(název)`, `.close()` |
| `Registration` | registrace uživatele | `.code`, `.expires_at`, `.complete(totp)`, `.safety_code`, `.cancel()` |
| `DevicePairing` | přidání zařízení | nové zařízení: `.fingerprint`, `.expires_at`, `.submit_code(totp)`, `.wait_for_approval()`, `.safety_code`, `.confirm_safety_code()`; na počítači jako `Request` (`purpose = "add_device"`): `.approve()`, `.deny()` |
| `Device` | zařízení uživatele | `.name`, `.kind` (počítač / telefon), `.fingerprint`, `.online`, `.info` (účet OS, verze apssh, verze OS, známé adresy), `.remove()` |
| `Nearby` | hledání a párování v LAN | `.start()`, `.found`, `.pair(zařízení)` → `NearbyPairing` (`.code`, `.confirm()`, `.reject()`), `.stop()` |
| `Contact` | přítel | `.address` (e-mail), `.alias` (lokální, volitelný), `.safety_code`, `.verify()`, `.send(…)`, `.connect()`, `.remove()` |
| `Request` | příchozí žádost | `.code`, `.who`, `.purpose`, `.approve()`, `.deny()`, `.require_2fa()`, `.ask_user()` |
| `Connection` | spojení | `.open_stream(název)`, `.open_datagram(název)`, `.path`, `.close()` |
| `Stream` | spolehlivý tok | `.write(data)`, `.read()`, `.close()` |
| `Message` | zpráva (i offline) | `.sender`, `.text` / `.data`, `.sent_at`, `.ack()` |
| `Secret` | sdílené tajemství | `.key`, `.locked`, `.unlock(totp)` |

Události: `NearbyFound`, `MessageReceived`, `RequestReceived`, `ConnectionOpened`,
`ConnectionClosed`, `DeviceAdded`, `ContactChanged`, `SafetyCodeChanged`, `PresenceChanged`,
`RegistrationEmailConfirmed`, `RegistrationExpired`, `AddressVerificationRequired`.

### A8.4 Ukázky

Python (chat):

```python
import apssh

client = apssh.Client.open(app="chat",
                           security=apssh.Security.standard())   # vrstvy bezpečnosti volí vývojář

if not client.registered:
    reg = client.register(email="jindrich@example.org")
    print("Kód registrace:", reg.code)                # porovnej se stránkou z e-mailu, naskenuj QR
    reg.complete(totp=input("Kód z telefonu: "))      # do 5 minut od potvrzení e-mailu
    print("Kód bezpečnosti:", reg.safety_code)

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
- **Verzování:** do 1.0 se API smí měnit; **od 1.0 semver** – menší verze jen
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

1. Aplikace zavolá registraci s **e-mailem** a ukáže **kód registrace** (`7319`).
2. **Relay** pošle na e-mail **jednorázový odkaz** (SMTP), platí **30 minut**.
3. Stránka služby ukáže kód k porovnání; po kliknutí (POST) relay založí uživatele `u_…`
   a tajemství TOTP (Redis) a ukáže **QR** pro autentikátor. Zařízení dostane
   `register_email_confirmed`.
4. Uživatel QR naskenuje.
5. **Do 5 minut od potvrzení e-mailu** zadá kód z telefonu. Relay nejdřív zkontroluje volný slot
   a zámek realmu, pak kód; ok → obsadí slot, účet je „zakládá se“ (TTL 5 min). Jinak se vše
   zneplatní (účet i tajemství TOTP se smažou, slot se uvolní).
6. Spárovaný QR je dál nepřístupný.
7. Zařízení vytvoří **uživatelský klíč identity** a první podepsaný seznam (`account_init`);
   účet → aktivní. `account_init` jde opakovat, dokud běží TTL.

Vrstvy: L6 `Registration` · L5 registrace, e-mail, 5min okno, 2FA · L4 uživatelský klíč, první
seznam zařízení · L2 obal relay · L1 cesta ke službě · L0 identita v čipu.

### R2 – Přidání dalšího zařízení

Nové zařízení vytvoří identitu a ukáže **otisk** → přihlásí se (TOTP) → na **počítači** žádost
s otiskem → porovnání a potvrzení → počítač zapíše zařízení do seznamu podepsaného **uživatelským
klíčem** a v odpovědi na žádost (`device_add_approve` → `device_add_result`, katalog zpráv) mu
doručí zamčená tajemství (počítači i uživatelský klíč, telefonu jen tajemství jeho aplikací). Telefon se přidá jen přes počítač. Po přidání
relay pošle na **e-mail účtu upozornění „bylo přidáno nové zařízení“** (jméno, třída, kdy, odkud).
**Párovací token:** `{pairing_id, device_id, user_id, issued_at, expires_at}` podepsaný
`token_signing_key`; platí **5 minut** (tolerance hodin ±60 s) a je **jednorázový – žádné
párování nejde přehrát**. Celé přidání se musí vejít do 5 minut, takže **vypnuté zařízení
spárovat nejde**. Žádost dostanou **všechny počítače účtu online**; platí první rozhodnutí,
ostatní dostanou „vyřízeno“. Žádný online → `peer_offline`.
**Potvrzení na novém zařízení (zásada E):** nové zařízení přijme uživatelský
klíč a seznam, až uživatel potvrdí, že **kód bezpečnosti na něm = kód na schvalujícím počítači**.
Jinak klíč zahodí. Tím ani napadený relay nepodstrčí novému zařízení cizí účet.
**Rozeslání seznamu:** relay pošle aktuální podepsaný seznam (`device_list_update`) po každém
`hello` a po každé změně.

Vrstvy: L6 `DevicePairing` · L5 2FA, doručení přes schránku, rozeslání seznamu · L4 třída
zařízení, podpis seznamu, výběr tajemství · L2 obálky a obalení tajemství · L0 čip.

### R3 – Odebrání, ztráta, obnova

- **V MVP se zařízení neodebírá – přepíše se novým přidáním:** přidání zařízení se stejným
  jménem (např. po přeinstalaci) **nahradí** jeho starý záznam v seznamu – nová verze seznamu
  už starý klíč nemá. Schvalující počítač to v P3 ukáže („nahradí MacBook 3F9A…0C21“). Výchozí
  jméno = `počítač (účet)` (dva uživatelé OS na jednom PC se nepřepíšou); porovnání po
  normalizaci NFC a bez rozdílu velikosti písmen; shodu určí schvalující počítač sám.
- **Pozor – nahrazení neodvolává:** starý počítač má dál uživatelský klíč (zamčený svým čipem),
  takže umí podepsat vlastní seznam. Bez rotace uživatelského klíče (po MVP) platí: **ztracený
  nebo ukradený počítač = trvalé riziko účtu**, dokud se účet nezaloží znovu (část E).
- **Ztráta čipu** (vymazání TPM, reset firmware, přeinstalace macOS) = ztráta identity
  i uživatelského klíče na tom počítači; s jediným počítačem = ztráta účtu (obnova je odložená).
  Proto GUI po registraci **důrazně doporučí přidat druhý počítač**. Virtuální stroj bez vTPM
  apssh nespustí.
- **Odebrání** z počítače (seznam bez něj, smazání jeho kopií tajemství, rotace) je **po MVP**
  (deferred).
- **Ztráta všech počítačů nebo telefonu:** obnovovací klíč a záložní kódy jsou odložené
  (deferred).

Vrstvy: L6 přidání (R2) · L5 rozeslání · L4 seznam (odebrání a rotace po MVP).

### R4 – Spojení a schválení

`connect(peer, app)` → L1 vybere cestu → L2 apssh obal (identita z L4) → L3 SSH přihlášení →
**háček schválení**: L6 doručí aplikaci `Request` → podle politiky aplikace (apssh: heslo účtu OS
na cíli, B2; jiné aplikace: panel / 2FA) → kanály.

Vrstvy: L6 politika, `Request`, `Connection` · L5 `connect`, token nohy · L4 je volající registrovaný
a neodvolaný? · L3 SSH, háček · L2 apssh obal · L1 cesta (443 / proxy; napřímo po MVP).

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
| **L6 API** | `Registration` | `DevicePairing` | – (po MVP) | `Request`, `Connection` | `Message` | `Secret` | `Contact` | `Nearby` |
| **L5 service** | e-mail, QR, 5 min, 2FA | 2FA, doručení | rozeslání | `connect`, noha | schránka | vydání po 2FA | pozvánky | – |
| **L4 identity** | uživatelský klíč | podpis seznamu, třída | nahrazení (rotace po MVP) | registrován? | komu | výběr, offline | pravidla důvěry | místní identity |
| **L3 session** | – | – | – | SSH, háček | živý kanál | – | – | – |
| **L2 secure** | obal relay | MLS, obalení | – | apssh obal | MLS | obalení | – | PAKE |
| **L1 transport** | ke službě | ke službě | ke službě | 443 / proxy | řídicí spojení | ke službě | ke službě | napřímo v LAN |
| **L0 platforma** | čip | čip | – | čip | – | čip | – | discovery |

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
  Role je v `device.json` (`role`: `client` · `server` · `both`) a zařízení ji hlásí relay
  v `hello`; příchozí spojení relay předá jen zařízení s rolí `server` nebo `both`. apssh běží
  **jen v přihlášené relaci uživatele** (B4). Jedno řídicí spojení na zařízení, jedna identita,
  jedna registrace.
- Relace končí v nativním shellu (zsh / PowerShell). Platformy: macOS 26, Windows 11.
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
  (obrazovka s ovládáním, schránka). Zvuk je po MVP, šifrované disky v M3.
- Kompatibilita: `ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code přes `ProxyCommand apssh call <cíl>`.
  `apssh call` mluví s běžícím apssh přes **místní IPC jen pro stejného uživatele** (Windows
  pojmenovaná roura s ACL účtu, macOS unixový soket `0600` v profilu). SSH klíč hostitele je
  softwarový klíč v profilu – pravost už prokázal apssh obal, proto `apssh ssh-config` vygeneruje
  blok s `HostKeyAlias <device_id>` a `StrictHostKeyChecking no` pro tento alias; jméno uživatele
  v SSH se ignoruje (vždy účet, pod kterým apssh běží). Doporučený `ControlMaster` – VS Code pak
  chce heslo jednou.
- Vzdálený přístup **jen mezi vlastními zařízeními uživatele** (kontakty k němu nemají přístup,
  pokud to politika výslovně nepovolí – výchozí ne).
- **Vestavěný chat** (část C) – volitelný, výchozí vypnutý.

## B2. Politika schválení (nad A8.2, řez R4)

- **Spojení = klíč zařízení + heslo účtu OS na cíli**: volající se přihlásí
  klíčem zařízení ze seznamu (čip) a **heslem uživatelského účtu OS cílového zařízení** – toho,
  který apssh na cíli ukazuje v info bloku (B5). Cíl heslo ověří přes OS (Windows `LogonUser`
  s `LOGON32_LOGON_NETWORK` – jen ověření; jméno ve tvaru účtu: místní `.\jméno`, Microsoft účet
  `MicrosoftAccount\e-mail`, Entra `AzureAD\upn`; macOS `ODRecord verifyPassword`), **neukládá ho**; heslo jde jen uvnitř apssh obalu. Cílový účet je
  vždy **ten přihlášený, pod kterým apssh běží**; shell a příkazy běží pod ním (apssh je spouští
  jako své podprocesy). 3 špatná hesla → blokace 15 min (uložená v profilu – přežije restart,
  na dvojici volající zařízení × účet); apssh blokuje dřív, než by zasáhlo zamykání účtu OS
  (Windows výchozí 10 pokusů), takže cizí zařízení účet v OS nezamkne. **Žádná záložní cesta** – účet bez hesla
  (např. jen PIN Windows Hello, Microsoft účet bez hesla, Entra bez hesla) se nepřipojí; info blok
  na to upozorní. Spike S1 ověří místní, Microsoft i Entra účty.
- **Heslo při každém spojení:** každé spojení (shell, příkaz, sftp, tunel, i z `ssh` / `git` /
  `rsync` / VS Code přes `apssh call`) chce heslo znovu; volající si ho nepamatuje.
- **TOTP z telefonu jen tam, kde se mění důvěra:** registrace, přidání zařízení a nová adresa
  (přes relay).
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
- **Fuzzing apssh obalu je podmínka vydání.** Instalace se správcem (pkg / MSI), podepsané.
- **Oprávnění macOS** (aplikace podepsaná Developer ID, hardened runtime, notarizace; průvodce
  při prvním spuštění je vyžádá a ukáže stav v Nastavení · oprávnění OS):
  - **Nahrávání obrazovky** (ScreenCaptureKit; macOS ho čas od času znovu potvrzuje – u
    počítače bez obsluhy klient ukáže „obrazovka není povolena“);
  - **Zpřístupnění** (vstup, event tap v Remote Ready);
  - **Místní síť** (macOS 15+);
  - **Plný přístup k disku** – průvodce o něj požádá (bez něj shell a sftp nevidí Dokumenty,
    Plochu a Stažené; stav ukáže Nastavení · oprávnění OS).

## B5. GUI

Nativní okno (`ithaca-lib` `view`/`gui`, vzor `ithaca-legacy-wlib/app/gui`), ikona v liště /
oznamovací oblasti. Záložky podle role: **klient** – Zařízení (seznam, Připojit), Spojení, Most
(prohlížeč); **server** – stav (kdo je připojen, Odpojit), žádosti k potvrzení, co profil povoluje,
Most (co dovolím); vždy Nastavení · Služba (relay, realm, **role**, registrace,
přidání zařízení) a info blok. Dále: Spojení (kanály, **přepis** přes `term` s maskováním při vypnutém ECHO), Historie,
Profil, Zařízení, Most, Disky, **Chat** (je-li zapnutý), Služba (stav), Nastavení (mapování
kláves – placeholder, displej, oprávnění OS). **Info blok**: uživatelský
účet OS zařízení, verze apssh, verze OS a **registrované (známé) adresy** zařízení z relay; totéž vidí vlastní zařízení účtu v seznamu zařízení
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
- Telefony později (chatová aplikace pro iOS / Android nad stejným API). Co chatu zatím chybí
  (deferred): push pro probouzení telefonů.

---

# Část D – realizace

## D1. ithaca-lib – komponenty podle vrstev

| Vrstva | Komponenta | Co dá | Pod ní |
|---|---|---|---|
| L6 | `ithaca::apssh` (fasáda) | jednoduché API, profily, politika, vlákno služby, C API, Python | L1–L5 |
| L5 | `ithaca::apssh::service` | klientská role: registrace, přidání zařízení, nová adresa, spojení, rozeslání seznamu, schránka; kodeky zpráv (`docs/protocols/apssh-messages.md`) a sans-I/O kontroly (token, seznam) i pro relay přes Python vazby | L4, L2, L1 |
| L4 | `ithaca::apssh::identity` (sans-I/O) | zařízení, uživatelský klíč, podepsané seznamy (verze), kontakty a aliasy, tajemství, místní identity | L2, `crypto` |
| L3 | `ithaca::apssh::session` | SSH kanály, přihlášení klíčem zařízení + heslem účtu OS (háček), datagramy (apssh media) | `ssh` (libssh), `osauth`, L2, L1 |
| L2 | `ithaca::apssh::secure` (sans-I/O) | obal relay, apssh obal, otisky (SHA-256, 64 hex), podpis párovacího tokenu, obálky, obalení, klíče médií | `crypto` |
| L1 | `ithaca::apssh::transport` | žebříček cest, WebSocket přes TLS 443 (platný certifikát), řídicí spojení a datové nohy, rámce, keepalive, obnova | `net`, `crypto` (TLS), systémová proxy |
| L0 | `net`, `crypto`, `discovery`, `ssh`, `config`, `log`, `osauth` | platforma a cizí knihovny za adaptéry; `config` (rozsah uživatele), `log` (`ithaca::log`), `osauth` (ověření hesla účtu OS: Windows `LogonUser`, macOS PAM / Open Directory; info o účtu a verzi OS) | OS, HW, 3rd-party |

Aplikační komponenty (`ithaca-lib`, ale **mimo** `ithaca::apssh`): `bridge`, `screen`, `video`,
`input`, `clipboard`, `audio` (most, B3); `term`, `process`, `desktop`, `fsmount`, `clouddrive`,
`gui` (přepis, shell, lišta a služba, disky, okno; dialogy Nastavení · Služba, Registrace, Přidat zařízení, info blok; B4–B6).

`ithaca-lib` je overlay nad HW a OS; změny a nové funkce knihovny jsou povolené. Pravidla codebase
jsou v kap. A1; obecná pravidla knihovny platí (port + adaptér, vrstvy jen dolů, dokumentace
a formáty s verzí, GUI nikdy nečeká, agent = jeden úkol, do `main` jen koordinátor).

## D2. Repozitář a sestavení

```
apssh/
  app/      aplikace apssh (GUI, role klient / server) – vrstva B
  relay/    apssh-relay (Python, základ access-manager; jádro z ithaca-lib přes vazby),
            šablony stránek a konzole, nginx, Redis, kontejnery (`relay/deploy/`)
  drive/    ithaca-drive (kontejner)
  docs/     spec, protokoly, stránka
  apssh-run.sh / apssh-run.ps1
```

Protokol (vrstva A) i GUI a síťové moduly žijí v `ithaca-lib` (doplňují se tam); `apssh` repo
obsahuje aplikaci a relay (segmentace podle A1 a D1). Licence
Apache-2.0. Repo je veřejné → zástupná jména serveru.

## D3. Spiky

S1 heslo účtu OS v keyboard-interactive u ssh/git/VS Code; místní, Microsoft a Entra účty; `ODRecord` · S4 libssh + mbedTLS · S6 apssh obal
(zlaté vektory, fuzzing) · S7 WebSocket přes nginx · S9 Windows libssh + ConPTY + **sftp server na Windows** (cesty `/C:/…`, UTF-8↔UTF-16, atributy) · S10 okno ithaca-lib
na Windows · S11 identita v čipu, offload; oprávnění macOS (TCC, odmítnutí odpovědnosti u podprocesů) · S13 latence obrazu · S14 vstup · S15 zvuk · S16 služba
a agenti · S17 průchod sítěmi · S12 / S18 / S19 disky · S20 identita v čipu (podpis hashe handshaku) ·
**S21 škálování relay: Redis cluster, pub/sub mezi uzly, směrování druhé nohy, perzistence AOF** ·
**S22 API vrstvy A na referenčním chatu (testovací aplikace v testech knihovny)** · **S23 vazba do Pythonu: nanobind vs. cffi nad C API, asyncio** · **S24 hledání v LAN: DNS-SD na macOS a Windows, multicast, izolace klientů, firewall, PAKE (CPace vs. SPAKE2)** · **S25 MLS: mlspp nad `crypto` (bez OpenSSL) vs. OpenMLS** · S8 hole punching · **S26 soket Redisu mezi dvěma rootless účty** · **S27 Remote Ready: pomocník
`uiAccess`, spolknutí vstupu, hlídací proces, zámek Macu**.

## D4. Milníky

- **M1 – MVP:** vrstva A: registrace (e-mail, QR, 5 min), identita v čipu, přidání zařízení,
  2FA, nová adresa, spojení a kanály (SSH), transport přes relay 443 + proxy (napřímo po MVP), relay
  (access-manager + `ithaca-lib`) s Redisem; vrstva B: aplikace `apssh` v relaci uživatele (role
  klient / server) na macOS a Windows, shell, sftp, přepis, vzdálená plocha (TCP).
- **M2:** zvuk, schránka, apssh media (UDP), další cesty
  transportu, zprávy a schránka (R5), mapování kláves.
- **M3:** sdílená tajemství (R6) a disky (trezor, Google Disk, ithaca-drive); kontakty (R7)
  a **vestavěný chat** (vlastní zařízení a přátelé, volby svícení), **hledání a párování v LAN,
  místní režim bez služby**.
- **M4:** passkey (fáze 2), hole punching, škálování relay na víc uzlů v provozu (S21 ověřeno už v M1).

---

# Část E – model hrozeb

Kdo může útočit, co vidí, co zmůže, co ho zastaví a co zbývá.

**Zásada: ovládnutí relay nesmí nic způsobit.** Relay není
kotva důvěry: všechno, co relay drží nebo rozhoduje (účty, tajemství TOTP, sloty, známé adresy,
tokeny), je jen **brána proti cizím**. Důvěru mezi zařízeními nesou jen věci, které relay
nepodvrhne: klíče v čipu, seznamy podepsané uživatelským klíčem, kódy bezpečnosti porovnané
očima, heslo účtu OS na cíli a šifra od konce ke konci. Napadený relay smí ublížit jen
**dostupnosti** (blokovat, zdržet) a vidí **metadata**; nesmí číst obsah, přidat zařízení do účtu
ani se připojit k počítači. Každý nový krok se proti této zásadě kontroluje.

| Útočník | Co vidí | Co zmůže | Co ho zastaví | Zbytkové riziko |
|---|---|---|---|---|
| **Napadený relay** (apssh-relay + Redis, včetně tajemství TOTP) | metadata (kdo, kdy, IP, objem), e-maily, veřejné klíče, obalená tajemství, šifrované zprávy MLS, tajemství TOTP (umí vyrobit kód) | blokovat, zdržet, zahodit zprávy; zadržet nový seznam | identita v čipu, šifra od konce ke konci, seznamy podepsané uživatelským klíčem s řetězem `previous_list_hash` a výměnou `(version, hash)` mezi zařízeními, ověřený dohodový klíč při obalení, kódy bezpečnosti porovnané očima, heslo účtu OS na cíli, MLS | dostupnost a metadata |
| **Útočník v LAN** | šifrovaný provoz, ohlášení (dočasné id, jméno) | podvrhnout se do párování, rušit | PAKE s kódem na obou zařízeních, měnící se identifikátory | DoS v LAN |
| **Pozorovatel sítě / inspekce TLS** | jméno relay (SNI), velikosti, časy | nic víc | dvě vnitřní šifry (obal relay, apssh obal) | analýza provozu (kdy a kolik) |
| **Ukradený počítač** (vypnutý / zamčený) | nic | nic bez přihlášení do OS | šifrování disku OS (FileVault / BitLocker – doporučit), klíč v čipu | **v MVP bez odvolání:** kdo se do OS přihlásí, má uživatelský klíč – trvalé riziko účtu do rotace (po MVP) |
| **Ukradený počítač** (přihlášený) | data relací a chatu v něm, tajemství v paměti (offline doba) | spojit se s vlastními zařízeními uživatele; podepsat vlastní seznam | heslo účtu OS na cíli | **v MVP trvalé riziko účtu** (odebrání a rotace po MVP) |
| **Ukradený telefon** (odemčený) | chat, TOTP | číst chat, potvrzovat 2FA | telefon nepřidá zařízení, nemá uživatelský klíč ani tajemství vzdáleného přístupu | chat (odvolání po MVP) |
| **Ukradený telefon + počítač** | vše daného uživatele | vše, co uživatel (hesla OS jen se znalostí) | heslo účtu OS na cílech | v MVP trvale (odebrání po MVP) |
| **Malware v počítači** (práva uživatele) | vše, co uživatel | vše, co uživatel | mimo rozsah apssh (ochrana koncového zařízení) | plný přístup uživatele |
| **Malware se správcem** | vše | vše včetně služby | mimo rozsah | – |
| **Napadené úložiště** (Google, ithaca-drive) | šifru, počet a velikosti souborů | smazat, vrátit starou verzi | Cryptomator (obsah i jména), verze a koš | metadata velikostí |
| **Zneužití registrace / spam** | – | zakládat účty, rozesílat pozvánky | limity, ověření e-mailu, „nepřijímat pozvánky“, nejde zjistit existenci účtu | otevřená registrace = stálá péče |

# Otevřené otázky

| # | Otázka | Stav / návrh |
|---|---|---|
| O7 | **Externí bezpečnostní posouzení** protokolu (L2, L4, MLS) a průběžný fuzzing (OSS-Fuzz / libFuzzer). | rozhodne se později, před vydáním |
