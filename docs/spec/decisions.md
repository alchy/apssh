# apssh – deník rozhodnutí

Rozhodnutí uživatele (U) a stavitele (S), všechna z 2026-12-10, v pořadí, jak padla. Platný stav
je v [design.md](design.md); starší znění návrhu v historii gitu.

## Základ (v1–v3)

- U: SSH server se schválením **každého** spojení v GUI, přepis relace vstup i výstup, celá
  konfigurace v GUI, jediná instance, ikona v liště (bliká při připojení).
- U: síť, protokol a OS patří do `ithaca-lib` (rozšiřuje se); aplikace řeší princip; logování přes
  `ithaca::log`; cizí knihovny pevně v `3rd-party/`, build nic nestahuje.
- U: SSH v `ithaca-lib` = libssh + mbedTLS (místo serveru v Go).
- U: důvěryhodné sítě (lze přidat i síť, kde počítač ještě nebyl); IPv6 z prefixu důvěryhodné sítě;
  odhalování zásahů do nastavení (podpis v klíčence); profil se zaškrtávátky.
- S: klíče s volbami z `authorized_keys` se neimportují; maskování vstupu při vypnutém ECHO;
  přepisy jen v paměti, pokud profil neřekne jinak.

## Mimo LAN (v4)

- U: koncept `apssh-concept`: tři vrstvy – obal relay, apssh protokol (od konce ke konci), SSH.
- U: prostředník se jmenuje **`apssh-relay`** (ne router ani gateway – „brána“ je výchozí brána sítě).
- U: dvě varianty: **direct (device2device)** a **device2relay**; relay nikdy nevidí obsah.
- S: direct na samostatném portu **2022**; prolog s id zařízení.

## Jedna aplikace (v5)

- U: jedna symetrická aplikace s režimem **volající / přijímající**; funkce stejné na obou
  platformách; relace v nativním shellu (zsh / PowerShell) – jde o protokol, ne o shell.
- U: platformy **zatím jen macOS a Windows**.
- U: `apssh-relay` = kontejner s libovolnou implementací (návrh Python).
- U: grafika = `ithaca-lib` (`view`, `gui`); změny, opravy a nové funkce `ithaca-lib` jsou povolené.
- U: `ithaca-lib` je overlay nad HW – kryptografie a síť se mohou přesunout do HW / OS.

## Most (v6)

- U: `apssh` je **transparentní most** mezi dvěma systémy: obrazovka s ovládáním, schránka, (soubory),
  obousměrně; co smí, určuje **lokální politika** každé strany.
- U: přenáší se i **zvuk**; mapování kláves – sekce v Nastavení, zatím placeholder.
- U: MIDI přes most odloženo.

## Otevřené otázky jedna po druhé (v7)

- U: přenos obrazu, zvuku a vstupu = vlastní UDP **apssh media**.
- U: webové rozhraní obrazovky vypuštěno z první fáze.
- U: **služba hned** (zamčená obrazovka, UAC, okna správce).
- U: jednotku na Windows vybere spike S12.
- U: **obyčejné SSH na :22 zrušeno** – jediný vstup je apssh protokol; SSH zůstává jádrem uvnitř.
- U: bez push; schválení **lokálně**, nebo **ATAP** přes relay – volba na zařízení, výchozí vypnuto.
- U: ATAP ověřuje **`access-manager`** (TOTP); e-mail jen jako upozornění.
- U: hole punching po relay, spolu s apssh media; mikrofon k protějšku odložen.
- U: obě nohy k relay přes **443 (a 80)**; inspekce TLS po cestě nevadí; protokol v `ithaca-lib`.

## Disky

- U: **Google Disk** jako svazek (Mac) / jednotka (PC); **každý počítač se ke Googlu připojuje přímo**.
- U: data na disku **šifrovaná**: hlavní klíč obalený pro každý počítač, **vytištěný obnovovací
  klíč**, formát **Cryptomator**; žádná nová krypto knihovna (S: ECDH P-256 kvůli TPM / Secure Enclave).
- U: přímé sdílení složek mezi počítači odloženo; přibývá **ithaca-drive** (úložiště na relay).

## Zjednodušení (v8)

- U: připojit jde i **po restartu před přihlášením** – služba zůstává.
- U: **MVP = shell + vzdálená plocha v LAN i přes relay (443)**.
- U: **jedna identita počítače** (P-256 v čipu) místo klíčů zařízení pro dvojice a souborů přes USB;
  přidání počítače = registrace + potvrzení otisku na stávajícím počítači.
- U: spojení identity v čipu s apssh protokolem rozhodne stavitel (spike S20).
- U: aplikace se jmenuje **`apssh`** (služba `apssh-svc`).
- U: plocha v MVP přes TCP v mostě, UDP apssh media až potom.
- U: spec přepsán čistě do `design.md`, `decisions.md`, `deferred.md`.
- U: v dokumentaci zástupná jména serveru (repo je veřejné).
- U: licence **Apache-2.0**; Google Disk z vlastního projektu Google Cloud; ithaca-drive **vlastní
  REST**; ATAP fáze 2 = **passkey** na telefonu.
- U: registrace prvního počítače: e-mail → odkaz z `access-manager` → QR pro spárování na relay →
  první počítač do 5 minut, jinak zneplatnit; spárovaný QR už nepřístupný.
- U + S: **2FA všude** – počítač (identita v čipu) + telefon (TOTP ověřený jen v `access-manager`):
  registrace, přidání počítače, **připojení (TOTP rovnou v přihlášení)**, **odemčení trezoru** (relay
  vydá obalenou kopii až po TOTP, hlavní klíč jen v paměti, offline doba 12 h), odebrání počítače.
  S: TOTP nešifruje klíče (6 číslic, mění se, symetrické tajemství), jen hlídá bránu; tajemství TOTP
  se na počítače nekopíruje.

## Dvě vrstvy (v9)

- U: návrh rozdělen na **dvě nezávislé vrstvy**: **apssh protokol** (framework v `ithaca-lib`,
  obecný – použitelný např. i pro chat) a **aplikace** nad ním (apssh = vzdálený přístup).
- U: identita uživatele vázaná na **e-mail nebo unikátní id** při registraci; **registrace ke službě
  je součástí protokolového frameworku**; protokol má jasné API oddělující ho od ostatních komponent.
- U: framework se jmenuje **apssh protokol**, aplikace **apssh**.
- U: **SSH zůstává vrstvou protokolu** (kanálová vrstva pro všechny aplikace).
- U: protokol umí **asynchronní zprávy se schránkou** na službě.
- U: **jedna služba**, adresy `uživatel@služba` (federace později).
- U: komunikace **vlastní zařízení + kontakty 1:1**; skupiny později.
- U: telefony (iOS, Android) **navrhnout teď, stavět později**.
- U: **server protokolu z `ithaca-lib`** (C++), ne zvlášť v Pythonu.
- U: schválení: **mechanismus v protokolu, politika v aplikaci**.
- U: `apssh-relay` **škálovatelný**: bezstavové uzly + **Redis** – **jediná databáze** i pro trvalý
  registr (perzistence AOF + RDB, po restartu se načte). S: registr `appendfsync always`, zbytek
  `everysec`; směrování mezi uzly přes pub/sub; klient Redisu v `ithaca-lib` (`kv`, hiredis).
- U: **API jednoduché i pro juniora**: overlay nad složitými vrstvami, jasně pojmenované metody,
  třídy pro konkrétní operace, **stejně snadno z Pythonu i C++**. S: dvě patra API (jednoduché nad
  pokročilým), C API pod C++, Python balíček nad C API (nanobind / cffi – S23), falešná služba
  v procesu pro vyzkoušení bez serveru.
- U: **chat vestavěný v aplikaci apssh** pro Mac a PC; uživatel ho povolí, nebo ne, a zvolí
  svícení (skrytý, pro má zařízení, pro přátele). S: výchozí vypnuto; přítomnost je soukromá
  i na úrovni protokolu (služba sdělí online jen povoleným); kontakt z chatu nemá přístup ke
  vzdálenému přístupu.
- U: **aplikace (vývojář) si volí vrstvy bezpečnosti**, např. zda chce 2FA s OTP. S: bezpečnostní
  profily `strict` / `standard` / `minimal` / `custom`; vždy zapnutá spodní hranice (identita
  v čipu, šifrování od konce ke konci, podepsaný seznam zařízení); služba může vyžadovat minimum;
  uživatel může jen zpřísnit. apssh vzdálený přístup = `strict`, chat = `standard`.
- U: služba `apssh-relay` je v průvodci **předvyplněná a lze ji změnit**.
- U: aplikace umí **hledání v LAN** (hlavně pro chat) – zařízení se najdou a spárují; **místní
  režim bez služby** (párování a chat i bez účtu a internetu); viditelnost pro párování **jen na
  pokyn, 2 minuty**. S: DNS-SD / mDNS + UDP multicast, párování krátkým kódem se závazkem
  (jako Bluetooth / ZRTP), měnící se identifikátory pro spárované, vzdálený přístup (`strict`)
  místní režim nepoužívá.
- U: **registrace otevřená všem**, velký rozsah se nepředpokládá. S: ověření e-mailu, limity,
  nejde zjišťovat existenci účtu, smazání účtu, logy 30 dní.
- U: **záložní kódy** k TOTP; ztráta telefonu i kódů = ztráta přístupu k účtu.
- U: **nové zařízení přítele**: uživatelský klíč identity (podepisuje seznam zařízení, kód
  bezpečnosti = jeho otisk), podepsané zařízení se přijme samo s upozorněním; nový uživatelský klíč
  = varování a nové ověření.
- U: vlastní zařízení v místním režimu bez účtu – **otevřená otázka** (O1); samostatná sekce
  Otevřené otázky.
- U: **telefon pro chat jen s už spárovaným počítačem**. S: telefon = vedlejší zařízení (přidá se
  jen potvrzením na počítači, sám nepotvrzuje, nedrží uživatelský klíč, dostane jen tajemství
  svých aplikací).

## Vrstvy codebase (v10)

- U: spec jako **plachta ve dvou směrech**: vodorovně vrstvy L0–L6, svisle řezy R1–R8, matice.
- S (přijato uživatelem): protokol rozdělen na L1 transport, L2 secure, L3 session, L4 identity,
  L5 service, L6 fasáda nad L0 platformou; závislost jen o vrstvu níž, aplikace jen na L6; L2, L4
  a kodeky L5 bez I/O (sans-I/O); síť a vlákna jen v L1 a L6; server = jiné složení stejných
  vrstev; verze a schémata po vrstvách; aplikační komponenty mimo `ithaca::apssh`; rozpočet
  velikosti vrstvy; testy ve třech patrech.

## Co jinak (v11)

- U: párování v LAN **standardní PAKE** (CPace / SPAKE2) místo vlastní konstrukce.
- U: zprávy **MLS** (RFC 9420) přes **mlspp** místo vlastních obálek – dopředná bezpečnost, skupiny.
  S: mlspp stojí na OpenSSL → spike S25 (vlastní poskytovatel kryptografie nad `crypto`, nebo
  OpenMLS).
- U: externí bezpečnostní posouzení – **rozhodnout později** (O7).
- U: **model hrozeb** jako kapitola i obrázek.
- U: **semver + stabilní C ABI od 1.0**.
- U: Redis: **šifrované zálohy mimo server**, pravidla pro Redis Cluster (hash tag uživatele),
  **odhad paměti a strop schránky**.

## Krok za krokem (cvičení, 2026-12-12)

- U: zařízení si **po instalaci** vygeneruje identitu a **profil zařízení**; ukládá se podle
  konvence ithaca-legacy (`configDir()`, `.ithaca-config`).
- U: profil zařízení **pro celý stroj** v `%ProgramData%` (macOS `/Library/Application Support`),
  nastavení uživatele v `%APPDATA%`. Důvod: `apssh-svc` běží jako SYSTEM (jeho `%APPDATA%` je
  `systemprofile`) a `%APPDATA%` je Roaming – profil zařízení nesmí cestovat na jiný počítač.
- U: profil zařízení **sjednocený pro macOS i Windows** – stejné pravidlo, stejný podstrom
  `.ithaca-config/apssh/`, stejný `device.json`; liší se jen kořen podle OS (jako `configDir()`).
  S: rozsah stroj na macOS `/Library/Application Support` (LaunchDaemon běží jako root); rozsah
  stroj bez záložní cesty.
- U: po instalaci a vytvoření profilu se **konfiguruje adresa relay (IP nebo FQDN) a jméno realmu**;
  S: realm je zvlášť od adresy (doména adres ≠ host relay) a slouží k ověření služby – relay musí
  nahlásit stejný realm.
- U: **každé „Použít“ v konfiguraci = test** – pokus o spojení na relay; **verze klienta ≥ verze
  relay**, jinak chyba.
- U: relay má **veřejné API**: na dotaz s verzí klienta **odpoví, zda je kompatibilní** (rozhoduje
  relay, ne klient).
- U: **relay musí mít TLS**, minimálně s certifikátem od bezplatné CA (Let's Encrypt); self-signed ne.
- U: relay v odpovědi řekne i **kapacitu** (je volný?); **klient rozliší verzi a kapacitu** a chybu
  oznámí podle příčiny.
- U: klient má **logovací subsystém z ithaca-lib** (`ithaca::log`) a **loguje vše**.
- U: konfigurace po krocích: **nejdřív jen adresa relay** (IP / FQDN) → klient se zeptá na
  **verzi** → když projde, relay na žádost klienta ukáže **dostupné realmy a kapacitu v nich**;
  po instalaci **256 slotů v realmu**, konfigurovatelné. (Nahrazuje zadávání realmu ručně
  a kapacitu „je relay volný“ v odpovědi `compat`.)
- U: klient se připojí **jen k volnému slotu** – v nabídce lze vybrat jen realm s volným slotem;
  když žádný není, **nelze pokračovat**.
- U: relay umí **uzamknout realm pro nové registrace**.
- U: **počet slotů a zamčení realmu nastavuje správce** v administraci relay – další část MVP relay
  (vedle čtení logů).
- U: **access-manager se nerozšiřuje**; relay používá jeho existující rozhraní. S: zakládání
  uživatele jen knihovnou `Admin` (HTTP API zakládat neumí) přes pomocníka v Pythonu; v
  access-manageru jen `u_…` + TOTP, vše ostatní v relay; e-mail posílá relay.
- U: uživatel je registrovaný pod svým **e-mailem**; **adresa = e-mail** – přítel v chatu vidí
  e-mail a může si k němu udělat **vlastní lokální alias**. S: interně neměnné `u_…`.
- U: **obnovovací klíč a záložní kódy na on-hold**; další na řadě je přidání druhého počítače (Mac
  k registrovanému Windows).
- U: „když už v realmu jsem, přidávám další zařízení“ → **slot = účet**; přidání zařízení k účtu
  slot nebere, plný ani zamčený realm mu nebrání.
- U: po přidání zařízení přijde **e-mailem upozornění, že bylo přidáno nové zařízení**.
- U: **tvar otisků vždy aspoň 64 znaků ASCII**. S: SHA-256 → 64 hex ve 16 skupinách po 4, s předponou
  podle role klíče; pro zařízení, kód bezpečnosti i klíč služby; porovnává se celý.
- U: **párovací token platí 5 minut** a jeho časová značka jde zkontrolovat; **vypnuté zařízení
  spárovat nejde** (nestihne se do 5 min); **žádné párování nejde přehrát**. „Nekomplikovat.“
- U: **párování v LAN bez služby (R8) na on-hold**.
- U: **OTP jen při registraci a párování přes relay; pak spojení heslem účtu OS na cíli** (klíč
  zařízení + heslo); **žádná záložní cesta**. Na zařízení je uživatelský účet OS – apssh ho ukazuje
  v **info bloku** spolu s verzí aplikace a verzí OS. Panel a ATAP pro běžné spojení odloženy.
- U: **relay si pamatuje adresy zařízení; při změně IP adresy požádá o OTP.**
- U: **registrované adresy jsou vidět v info bloku apssh** vedle účtu OS, verze apssh a verze OS.
- U: **GUI se staví na `ithaca-lib`**, relevantní síťové moduly se doplňují tam; repo se segmentuje podle dřívější dohody (A1, D1, D2). S: doplněny moduly z kroků (`config`, `log`, `osauth`, API relay, admin).
- U: **access-manager je základ apssh-relay** – kód se převezme jako předloha a rozšíří; samostatný
  access-manager pro apssh odpadá. (Nahrazuje „access-manager se nerozšiřuje“, pomocníka v Pythonu
  i převzetí kódu nad svazkem access-manageru.)
- U: **relay v Pythonu** z access-manageru, jádro protokolu z `ithaca-lib` přes Python vazby (A1 bod 4).
- U: **vše v Redisu**, i účty a tajemství TOTP; souborové úložiště access-manageru se nepřebírá.
- U: **zásada – ovládnutí relay nesmí nic způsobit** (kap. E): relay je jen brána proti cizím,
  důvěru nesou čip, podpisy uživatelským klíčem, kódy bezpečnosti, heslo OS a šifra od konce ke
  konci. Napadený relay = jen dostupnost a metadata.
- U: **P4 – nové zařízení přijme uživatelský klíč až po potvrzení „kód bezpečnosti = kód na PC“** (zásada E).
- U: **obal relay = Noise NK + podpis hashe handshaku čipem** (ECDSA P-256); klíč relay z `compat`
  v `device.json`. (Revize B1.)
- U: **apssh obal = Noise NN + podpisy hashe handshaku čipem na obou stranách + kontrola proti
  podepsanému seznamu**, prolog `apssh/1` + obě id. O3 uzavřena, S20 jen ověří podpis čipem. (Revize B2.)
- U: **dva klíče P-256 v čipu na zařízení**: podpisový (identita, otisk, handshaky) a dohodový
  (odemykání zamčených tajemství), dohodový podepsaný podpisovým, oba v seznamu. (Revize B5.)
- U: **přesné formáty**: otisk = SHA-256(role ‖ 0x00 ‖ klíč), P-256 SEC1 65 B, Ed25519 / X25519
  32 B; seznam zařízení = deterministické CBOR + podpis Ed25519; uživatelský klíč Ed25519
  v softwaru zamčený dohodovým klíčem čipu. O6 uzavřena. (Revize B4.)
- U: **klíče (názvy polí) všude explicitně, žádné zkratky** – `version`, ne `v`. Platí pro CBOR
  na drátě, `device.json`, JSON API i Redis.
- U: **katalog řídicích zpráv a chyb** v `docs/protocols/apssh-messages.md`: obálka `{type, request_id}` / `{reply_to, result | error}`, oznámení bez `request_id`; zprávy pro kroky 2 → V3 a novou adresu. (Revize B3.)
