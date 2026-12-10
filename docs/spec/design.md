# apssh – návrh (v9, platný stav)

**apssh = Autumn Partials SSH.** Tento soubor popisuje jen **platný stav** návrhu. Proč je co tak,
je v [decisions.md](decisions.md), co je záměrně odložené, v [deferred.md](deferred.md); starší
verze v `docs/archive/`; přehledová stránka v obrázcích je [`docs/architektura.html`](../architektura.html).

Stav: v9 k finálnímu schválení, 2026-12-10.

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
  v `ithaca-lib` (klient i server) a aplikacím se ukazuje **jen přes API** (kap. A10).
- **Vrstva B – aplikace** používají jen API. Aplikace **apssh** pro Mac a PC obsahuje dva moduly:
  **vzdálený přístup** (shell, plocha, disky – jen vlastní zařízení) a **vestavěný chat** (vlastní
  zařízení a přátelé – kontakty); chat si uživatel zapne, nebo ne, a zvolí, jak „svítí“ (část C).
  Chatová aplikace pro telefony přijde později nad stejným API.
- Zhruba podle OSI: vrstva A = relační a prezentační vrstva (identita, relace, šifrování, kanály)
  nad transportem; vrstva B = aplikační vrstva.

---

# Část A – apssh protokol (framework)

## A1. Principy

- **Transparentní API:** aplikace nevidí síť, kryptografii, server ani transport; vidí uživatele,
  zařízení, kontakty, žádosti, spojení, kanály a zprávy.
- **Server nikdy nevidí obsah** spojení, zpráv ani tajemství – jen metadata (kdo, kdy, objem).
- **Dva faktory všude, kde se rozhoduje o důvěře:** zařízení (identita v čipu) + telefon (TOTP,
  později passkey).
- **Navrženo i pro telefony** (iOS, Android) – žádné předpoklady desktopu v protokolu, úsporné
  držení spojení, probouzení; první implementace macOS a Windows (klient) a Linux (server).
- **Aplikace jsou oddělené:** každá má identifikátor (`apssh`, `chat`, …); kanály, zprávy, politiky
  a tajemství jsou v jmenném prostoru aplikace.
- SSH je **kanálová vrstva protokolu** (multiplex kanálů RFC 4254) pro všechny aplikace.

## A2. Služba, identita, adresy

- **Služba** = nasazení serveru protokolu (realm, např. `example.org`); dnes jedna, adresy jsou ale
  od začátku ve tvaru **`uživatel@služba`**, aby šla později přidat federace bez změny protokolu.
- **Výběr služby při nastavení:** adresa `apssh-relay` je v průvodci **předvyplněná** výchozí službou
  zabudovanou v aplikaci (skutečná adresa v neveřejné konfiguraci sestavení) a **lze ji změnit** na
  vlastní server. Při zadání se služba ověří (verze protokolu, realm, otisk certifikátu k potvrzení).
  Změna služby později = nová registrace (účet patří ke službě); místní kontakty (A12) zůstávají.
- **Uživatel** = účet u služby, svázaný při registraci s **e-mailovou adresou nebo unikátním id**
  (služba přidělí neměnné interní id `u_…`; e-mail je přihlašovací jméno a dá se změnit).
  Druhý faktor uživatele: TOTP v `access-manager`.
- **Zařízení** = počítač nebo telefon uživatele s **identitou v čipu**: pár klíčů P-256, soukromý
  klíč v Secure Enclave / TPM (na telefonu Secure Enclave / StrongBox), nikdy ho neopustí. Id
  zařízení = otisk veřejného klíče. N zařízení = N identit.
- **Uživatelský klíč identity** = podpisový klíč uživatele, sdílený mezi jeho **počítači** jako
  sdílené tajemství (A8: obalený pro každý počítač, chráněný 2FA, zálohovaný obnovovacím klíčem).
  Podepisuje **seznam zařízení** uživatele; jeho otisk je **kód bezpečnosti** uživatele (A4) – přidáním
  zařízení se nemění.
- **Počítač vs. telefon:** počítač (Mac, PC) je **hlavní zařízení** – drží uživatelský klíč, smí
  potvrzovat a odvolávat zařízení. Telefon je **vedlejší zařízení**: přidá se jen potvrzením na
  počítači (uživatel tedy musí mít spárovaný aspoň jeden počítač), sám zařízení nepotvrzuje,
  uživatelský klíč nedrží a dostane jen tajemství aplikací, které na něm běží (např. chat, ne trezor
  apssh). Ukradený odemčený telefon má sice oba faktory (aplikaci i autentikátor), ale vlastní
  zařízení si přes něj nepřidá a ke vzdálenému přístupu ani diskům se nedostane; chat v něm je
  čitelný, dokud ho uživatel z počítače neodvolá (chrání zámek telefonu / biometrie).
- **Kontakt** = jiný uživatel téže služby, se kterým je navázaná vzájemná důvěra (kap. A4).
- **Kdo se smí registrovat:** kdokoli (otevřená registrace), rozsah se nepředpokládá velký.
  Ochrana: ověření e-mailu, limity registrací a pozvánek (na IP a účet), volba „nepřijímat
  pozvánky“, služba na dotaz po adrese odpovídá stejně pro existující i neexistující účet
  (nejde zjišťovat, kdo je registrovaný). **Smazání účtu** uživatelem smaže registr, schránku,
  obalená tajemství a data na ithaca-drive; logy metadat se drží 30 dní.
- **Přítomnost (online) je soukromá:** služba sdělí „je online“ jen tomu, komu to uživatel dovolil
  (*nikomu* / *jen mým zařízením* / *kontaktům* / *vybraným kontaktům*), a to pro každou aplikaci
  zvlášť. Bez dovolení se nedá zjistit ani dotazem na adresu – služba odpovídá stejně pro
  „offline“ i „skrytý“.
- **Podepsaný seznam zařízení:** zařízení uživatele podepisují seznam jeho zařízení; server ho jen
  uchovává a rozesílá – přidat zařízení sám nemůže.

## A3. Registrace ke službě (součást frameworku)

**První zařízení = registrace uživatele:**

1. Aplikace zavolá registraci s **e-mailem** (nebo zvoleným id); zobrazí **kód registrace** (`7319`).
2. Služba (`access-manager`) pošle na e-mail **odkaz** (jednorázový, krátká platnost).
3. Odkaz otevře stránku služby; ta ukáže kód registrace k porovnání a teprve po kliknutí (POST –
   poštovní skenery odkazy otevírají) **QR pro spárování** autentikátoru (TOTP).
4. Uživatel QR naskenuje do autentikátoru v telefonu.
5. Od spárování se musí **do 5 minut připojit první zařízení** (dokončí registraci TOTP kódem
   a odešle identitu); jinak se spárování i rozpracovaná registrace zneplatní.
6. **Spárovaný QR je dál nepřístupný** (párovací token `access-manager` zaniká prvním přihlášením).
7. Aplikace vytvoří **uživatelský klíč identity** a ukáže k vytištění **obnovovací klíč** a **10
   záložních kódů** (jednorázové náhrady TOTP). **Ztratí-li uživatel telefon i záložní kódy, přístup
   k účtu ztratí** (rozhodnutí uživatele) – účet nejde obnovit ani správcem.

**Další zařízení (jeden obřad):** nové zařízení vytvoří identitu a ukáže **otisk** → přihlásí se
(TOTP) → na **počítači**, který už je registrovaný, se ukáže žádost s otiskem → uživatel otisky
porovná a potvrdí → počítač zapíše nové zařízení do seznamu podepsaného **uživatelským klíčem**
a doručí mu (zprávou, kap. A7) sdílená tajemství zamčená pro jeho identitu (počítači i uživatelský
klíč, telefonu jen tajemství jeho aplikací). Porovnání otisku brání podstrčení klíče napadeným serverem. USB / QR
export a import zůstává volitelný.

**Odebrání zařízení:** z kteréhokoli registrovaného zařízení nebo na stránce služby (TOTP) →
podepsaný seznam bez něj, jeho obalené kopie tajemství se smažou, nabídne se rotace.

**Žádné registrované zařízení po ruce** (všechna ztracená): nové zařízení se přidá na **stránce
služby** – přihlášení e-mailem + TOTP, porovnání otisku nového zařízení, potvrzení; staré se tamtéž
odvolají. Sdílená tajemství (A8) včetně uživatelského klíče mu nemá kdo obalit → obnoví se jen
z **vytištěného obnovovacího klíče** (pak se pro přátele nic nemění); bez něj vznikne **nový
uživatelský klíč** (přátelé uvidí změnu kódu bezpečnosti, A4) a data jsou ztracená (poctivě v GUI). U profilu `strict` je tato cesta volba služby
(lze vypnout – pak jen přes stávající zařízení).

Samoobslužná registrace s e-mailem a stránka s QR se doplní do `access-manager` (naše komponenta).

## A4. Kontakty (1:1)

- Uživatel může navázat důvěru s jiným uživatelem téže služby: **pozvánka** (adresa
  `petr@example.org` nebo QR / odkaz) → druhá strana přijme → **porovnání otisků uživatelů** (kód
  bezpečnosti, jako u Signalu) – osobně, QR nebo jiným kanálem.
- Kontakt zná podepsaný seznam zařízení druhého uživatele; spojení i zprávy jdou na všechna jeho
  zařízení.
- **Kód bezpečnosti = otisk uživatelského klíče identity** (A2) – přidáním nebo odebráním zařízení
  se nemění.
- **Přítel přidá zařízení** (seznam podepsaný jeho uživatelským klíčem) → aplikace ho **přijme sama
  a upozorní** („Petr přidal zařízení *notebook*“) – rozhodnutí uživatele.
- **Přítel má nový uživatelský klíč** (obnova bez obnovovacího klíče) → **varování** „Petrův kód
  bezpečnosti se změnil“, zprávy k němu stojí, dokud se kód znovu neověří (nebo „důvěřovat i tak“).
  Napadený server tak nemůže tiše podstrčit cizí zařízení ani klíč.
- Které aplikace smí kontakt používat (např. chat ano, apssh ne), rozhoduje politika aplikace.
- Skupiny později (MLS, RFC 9420) – viz [deferred.md](deferred.md).

## A5. Žádosti a schválení (mechanismus v protokolu, politika v aplikaci)

- Každé příchozí spojení, nové zařízení i nový kontakt je **žádost**: kód žádosti (`4821`, stejný
  vidí obě strany), kdo (uživatel, zařízení, otisk), odkud, která aplikace, účel.
- Protokol žádost předá **aplikaci přes API** a ta podle své politiky odpoví:
  *povolit* · *zeptat se uživatele* (lokálně, panel) · *vyžádat 2FA* · *zamítnout*.
- **2FA přes službu:** druhou stranu protokol požádá o **TOTP** (uvnitř přihlášení, např. v
  terminálu) a ověří ho řídicím spojením u `access-manager` (`authenticate(user, {"totp": …},
  purpose)` → verdikt). Alternativa: schvalovací stránka služby (kód žádosti, TOTP, Povolit – POST).
  Limit 5 min; 3 špatné kódy → zamítnuto a blokace 15 min.
- **TOTP nic nešifruje** (6 číslic, mění se, symetrické tajemství) – **otevírá bránu** u strany,
  která něco drží; tajemství TOTP drží jen `access-manager`, na zařízení se nekopíruje. Bez spojení
  se službou zbývá lokální schválení.
- **ATAP** („Povolit apssh-relay Access Token Approval“) = volba zařízení, zda smí schválení přijít
  přes službu (2FA); výchozí vypnuto.
- **Fáze 2:** passkey (WebAuthn) v telefonu podepíše výzvu a cíl ji ověří sám.

### A5.1 Bezpečnostní profily – volí vývojář aplikace

Požadavek uživatele (2026-12-10): **aplikace si vybere, které vrstvy bezpečnosti zapne** – např.
zda chce 2FA s OTP, nebo ne. Rozhoduje vývojář aplikace při `Client.open(...)`.

**Vždy zapnuté (spodní hranice protokolu, nejde vypnout):** identita zařízení v čipu, šifrování od
konce ke konci (apssh obal), podepsaný seznam zařízení, server nevidí obsah.

**Volitelné vrstvy:**

| Vrstva | `strict` | `standard` | `minimal` |
|---|---|---|---|
| 2FA (TOTP) při registraci uživatele | ano | ano | ne – jen ověření e-mailu |
| přidání zařízení: porovnání otisku na stávajícím zařízení | ano | ano | ano |
| 2FA při přidání zařízení | ano | ano | ne |
| schválení příchozího spojení | vždy (u cíle nebo 2FA) | jen od nových protějšků | ne |
| 2FA při spojení | když u cíle nikdo není (ATAP) / vždy | ne | ne |
| 2FA pro sdílená tajemství (vydání kopie) | ano, offline 12 h | ano, offline 30 dní | ne |
| přítomnost (online) | podle uživatele | podle uživatele | podle uživatele |
| typické použití | apssh – vzdálený přístup | chat | testy, uzavřená LAN |

- Profil jde i poskládat po vrstvách (`Security.custom(...)`); jména vrstev jsou v API výčtem.
- **Služba může nastavit minimum** (realm): když správce vyžaduje 2FA při registraci, aplikace
  s `minimal` dostane srozumitelnou chybu („služba vyžaduje 2FA – použij `standard` nebo vyšší“).
- Uživatel může v aplikaci profil **zpřísnit**, ne povolit méně, než zvolil vývojář.
- Aplikace apssh: vzdálený přístup `strict`, vestavěný chat `standard`.

## A6. Spojení a kanály

- **Spojení** mezi dvěma zařízeními (vlastními nebo kontaktu) pro určitou aplikaci:
  `connect(peer, app)`; příjem `listen(app)` → žádost (A5) → spojení.
- **Obálky:**
  ```
  přes službu:  zařízení ══ obal relay ══► apssh-relay ◄══ obal relay ══ zařízení
                   └──── apssh obal (od konce ke konci, identity zařízení) ──────┘
                   └──── SSH (kanály, přihlášení identitou, schválení) ──────────┘
  napřímo:      zařízení ══ apssh obal ══════════════════════════════════════► zařízení
                   └──── SSH ───────────────────────────────────────────────────┘
  ```
  - **obal relay** – kdo smí na službu (identita zařízení);
  - **apssh obal** – šifra od konce ke konci mezi zařízeními; prolog `apssh/1` + id zařízení;
    neznámá / odvolaná identita → zavřít bez odpovědi. Spojení identity v čipu s Noise (X25519)
    rozhodne stavitel spikem S20 (Noise XX s klíčem podepsaným čipem, nebo TLS 1.3 s klíčem v čipu);
  - **SSH** – kanálová vrstva pro všechny aplikace: přihlášení identitou zařízení
    (`ecdsa-sha2-nistp256`), schválení uvnitř přihlášení (keyboard-interactive), multiplex kanálů.
- **Kanály** (API): **proud** (spolehlivý, uspořádaný – SSH kanál), **datagram** (nespolehlivý,
  pro obraz a zvuk – apssh media přes UDP, záloha proud), **požadavek/odpověď**. Typ kanálu je
  ve jmenném prostoru aplikace (`apssh.shell`, `apssh.bridge`, `chat.messages`, …); standardní SSH
  kanály (`session`, `direct-tcpip`, sftp) zůstávají pro aplikace, které je chtějí (apssh).
- **apssh media** (datagramy): vlastní tenký UDP protokol – šifrování jako WireGuard klíči
  odvozenými z apssh obalu, FEC Reed-Solomon, bez opakování, řízení toku podle zpoždění; přes
  službu UDP port, záloha proud.

## A7. Zprávy a schránka

- **Asynchronní zprávy** pro případ, kdy druhá strana není online: `send(peer, app, data)`.
- Odesílatel zprávu zašifruje **pro každé cílové zařízení zvlášť** (ECDH P-256 + HKDF + AES-GCM na
  identitu zařízení) a podepíše identitou svého zařízení; služba ji drží ve **schránce** zařízení
  (nevidí obsah) a doručí, až se připojí; potvrzení doručení; TTL (výchozí 30 dní) a strop velikosti.
- Použití: chat; v apssh žádosti o přidání zařízení, doručení obalených tajemství, upozornění.
- Poctivě: šifrování na statický klíč zařízení nemá **dopřednou bezpečnost** – kompromitace klíče
  zařízení by odhalila zprávy ve schránce; pro chat později double ratchet (deferred).
- Velká data (soubory) zprávy nenesou – aplikace použije vlastní úložiště (apssh: ithaca-drive).

## A8. Sdílená tajemství uživatele

- Uživatel má tajemství sdílená mezi svými zařízeními (např. hlavní klíč trezoru apssh, záloha
  historie chatu). Každé je **obalené pro identitu každého zařízení** (ECDH P-256 + HKDF +
  AES-256-GCM); obalené kopie drží služba (nerozbalí je).
- **Čip nikdy neopustí soukromý klíč zařízení** – tajemství si zařízení ze své obalené kopie rozbalí
  do paměti.
- **2FA pro tajemství:** služba obalenou kopii vydá až po TOTP; zařízení drží tajemství v paměti,
  zapečetěné čipem nejvýš po offline dobu (výchozí 12 h), pak znovu TOTP.
- API: `secret(app, jméno)` → klíč; aplikace z něj odvozuje vlastní klíče.
- **Obnova:** vytištěný obnovovací klíč pro tajemství, kde to aplikace chce (apssh trezor)
  a pro **uživatelský klíč identity** (protokol).
- **Tajemství podle aplikace a třídy zařízení:** telefon dostane jen tajemství aplikací, které na
  něm běží; uživatelský klíč identity jen počítače.

## A9. Transport a průchod sítěmi

| # | Cesta | Kdy |
|---|---|---|
| 1 | napřímo TCP (+ UDP) na port protokolu (výchozí 2022) | LAN, VPN, přesměrovaný port |
| 2 | služba: WebSocket přes TLS :443 | běžné sítě |
| 3 | služba přes HTTP proxy: `CONNECT :443` (systémová proxy, ověření přes OS) | firemní sítě |
| 4 | tunel v HTTP/2–3 (RFC 8441, MASQUE) | po MVP |
| 5 | :80 – WebSocket bez TLS nebo dlouhé dotazování | poslední záloha, po MVP |
| 6 | hole punching (napřímo přes NAT, s pádem na službu) | M4 |

Zkouší se souběžně, drží se první funkční. **Inspekce TLS po cestě nevadí** (vnější TLS jen
dopravní obal, systémová důvěra, bez pinování; důvěra stojí na identitách uvnitř). Provoz je
skutečné HTTPS/WebSocket, nic se nepřestrojuje. Malé rámce, keepalive, obnova relace. Zařízení drží
s jednou službou **řídicí spojení** (žádosti, zprávy, přítomnost); telefony úsporně (probouzení
push od Apple / Google až s telefony – nese jen „probuď se“, bez obsahu).

## A12. Místní síť: hledání a párování v LAN

Požadavek uživatele (2026-12-10), hlavně pro chat: zařízení ve stejné LAN se **najdou** a spárují.

- **Hledání:** zařízení se ohlásí v LAN přes **DNS-SD / mDNS** (služba `_apssh._tcp`; macOS Bonjour,
  Windows 10+ systémové API), záloha **UDP multicast**. Komponenta `ithaca-lib` `discovery`.
- **Viditelnost jen na pokyn (rozhodnutí uživatele):** pro nové párování je zařízení vidět jen po
  „Hledat v okolí“ / „Být vidět“ a **jen 2 minuty**; ohlášení nese dočasný náhodný identifikátor
  a jméno, které uživatel zvolil – žádný otisk ani adresu účtu.
- **Párování s krátkým kódem:** vybereš protějšek → zařízení si vymění klíče (ECDH; nejdřív závazek
  ke klíči, pak jeho odhalení – útočník v LAN si nemůže klíč „dopočítat“ ke kódu) → **obě ukážou
  stejný kód** (6 číslic nebo 4 emoji, odvozený z výměny) → porovnáte a potvrdíte na obou.
  Jiný kód = někdo uprostřed → zrušit. (Princip jako číselné porovnání u Bluetooth / ZRTP.)
- **Výsledek:** stejný účet → přidání **vlastního zařízení** (kód nahrazuje porovnání otisku, 2FA
  podle profilu); jiný uživatel → **přítel (kontakt)**.
- **Místní režim bez služby (rozhodnutí uživatele):** párování a chat fungují i **bez účtu
  a bez internetu** – identita = jen klíč zařízení v čipu, kontakt platí místně a spojení jde přímo
  v LAN (port 2022). 2FA v místním režimu není (není kdo by ověřil TOTP). Když se obě strany
  později registrují u služby, kontakt se **povýší** (obě zařízení podepíšou vazbu místní identity
  na účet) a funguje i mimo LAN.
- **Kdo smí místní režim:** jen aplikace s profilem, který to dovolí – vestavěný chat (`standard`)
  ano; vzdálený přístup apssh (`strict`) vyžaduje účet u služby (2FA).
- **Spárovaná zařízení se pak najdou sama:** ohlašují se **měnícím se identifikátorem** (odvozeným
  ze sdíleného tajemství páru a času), který poznají jen spárované protějšky – kdo je v síti, nejde
  sledovat; spojení v LAN jde napřímo, bez serveru.
- **Meze (poctivě):** sítě s izolací klientů (hotely, hostovská Wi-Fi) multicast nepustí – pak
  párování QR kódem nebo přes službu; firewall Windows se při prvním ohlášení zeptá (instalátor
  přidá pravidlo). Spike S24.

## A10. API – jednoduché pro každého, i z Pythonu

Požadavek uživatele (2026-12-10): API musí být **jednoduché a vstřícné i pro juniora**, má být
**overlay nad složitými vrstvami** (transport, kryptografie, SSH, služba, Redis), s **jasně
pojmenovanými metodami** a **třídami pro konkrétní operace**, a musí jít **stejně snadno použít
z Pythonu i z C++**.

### A10.1 Dvě patra API

- **Jednoduché API** (výchozí): pár tříd, rozumné výchozí hodnoty, žádné pojmy jako „Noise“,
  „kanál SSH“ nebo „žebříček transportů“ – ty řeší framework sám (overlay).
- **Pokročilé API** (pro ty, kdo to potřebují): volby transportu, vlastní typy kanálů, datagramy,
  jemná politika, diagnostika cesty. Je to stejná knihovna – jednoduché API je nad ním postavené.

### A10.2 Třídy jednoduchého API

| Třída | K čemu | Hlavní metody / vlastnosti |
|---|---|---|
| `Security` | volba vrstev bezpečnosti (A5.1) | `Security.strict()`, `.standard()`, `.minimal()`, `.custom(...)` |
| `Client` | vstupní bod: zařízení, služba, aplikace | `Client.open(app=…)`, `.registered`, `.register(email)`, `.devices`, `.contacts`, `.connect(cíl)`, `.listen()`, `.events()`, `.close()` |
| `Registration` | registrace uživatele (e-mail, QR, 5 min) | `.code`, `.expires_at`, `.complete(totp)`, `.cancel()` |
| `DevicePairing` | přidání dalšího zařízení | `.fingerprint`, `.wait_for_confirmation()` / na stávajícím: `.confirm()`, `.reject()` |
| `Device` | jedno zařízení uživatele | `.name`, `.fingerprint`, `.online`, `.remove()` |
| `Nearby` | hledání a párování v LAN (A12) | `client.nearby.start()`, `.found`, `.pair(zařízení)` → `NearbyPairing` (`.code`, `.confirm()`, `.reject()`), `.stop()` |
| `Contact` | kontakt (jiný uživatel) | `.address`, `.safety_code`, `.verify()`, `.send(text/data)`, `.connect()`, `.remove()` |
| `Request` | příchozí žádost (spojení, zařízení, kontakt) | `.code`, `.who`, `.purpose`, `.approve()`, `.deny()`, `.require_2fa()`, `.ask_user()` |
| `Connection` | spojení s jiným zařízením | `.open_stream(název)`, `.open_datagram(název)`, `.path` (napřímo / služba / proxy), `.close()` |
| `Stream` | spolehlivý tok dat | `.write(data)`, `.read()`, `.close()` |
| `Message` | zpráva (i offline doručená) | `.sender`, `.data` / `.text`, `.sent_at`, `.ack()` |
| `Secret` | sdílené tajemství uživatele | `Client.secret(název)` → `.key`, `.locked`, `.unlock(totp)` |

Události (`client.events()`): `NearbyFound`, `MessageReceived`, `RequestReceived`, `ConnectionOpened`,
`ConnectionClosed`, `DeviceAdded`, `ContactChanged`, `PresenceChanged`, `RegistrationExpired`.

### A10.3 Ukázky

Python (chat):

```python
import apssh

client = apssh.Client.open(app="chat",                # identita zařízení z čipu, služba z nastavení
                           security=apssh.Security.standard())   # vrstvy bezpečnosti volí vývojář

if not client.registered:
    reg = client.register(email="jindrich@example.org")
    print("Kód registrace:", reg.code)                # porovnej se stránkou z e-mailu, naskenuj QR
    reg.complete(totp=input("Kód z telefonu: "))      # do 5 minut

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
shell->write("ls
");

while (auto event = client->nextEvent()) {            // z vlákna aplikace, nikdy neblokuje GUI
    if (auto* data = event->as<apssh::StreamData>()) print(data->bytes);
}
```

### A10.4 Jazyky a pravidla

- **Jádro v C++** (`ithaca-lib`, komponenta `apssh`), pod ním **ploché C API** `apssh_c.h`
  (C11, neprůhledné ukazatele, kódy chyb) – stabilní rozhraní pro další jazyky.
- **Python:** balíček `apssh` (pip) nad C API – stejné třídy a jména jako v C++ (v `snake_case`),
  chyby jako výjimky (`apssh.ApprovalDenied`, `apssh.NotRegistered` …), synchronní i `asyncio`
  varianta událostí, typové anotace. Vazba: nanobind nebo cffi – rozhodne spike S23.
- **C++:** chyby hodnotou (`Result<T>`), události frontou (`nextEvent()`), žádná zpětná volání ze
  služby do aplikace, nic neblokuje vlákno GUI – podle pravidel `ithaca-lib`.
- **Jména:** anglicky, celá slova, sloveso pro akci (`connect`, `send`, `approve`), podstatné jméno
  pro třídu; jedna třída = jedna operace nebo věc; žádné zkratky (`Registration`, ne `Reg`).
- **Pro začátečníky:** návod „za 10 minut“ v `docs/api/apssh.md` (Python i C++), ukázky se
  spouštějí jako testy; **falešná služba v procesu** (`apssh.testing.FakeService` /
  `apssh::testing::FakeService`) – vše jde vyzkoušet bez serveru a bez čipu; srozumitelné chybové
  hlášky s radou („Zařízení není registrované – zavolej `client.register(email)`“).
- Formáty na drátě v `docs/protocols/` s číslem verze: `apssh-protocol.md`, `apssh-tunnel.md`,
  `apssh-media.md`, `apssh-messages.md`, `apssh-registry.md`.

## A11. Služba (server protokolu)

- **`apssh-relay`** je server protokolu, postavený z **`ithaca-lib`** (stejná implementace jako
  klient, C++ na Linuxu, kontejner): obal relay, spojování proudů, řídicí spojení, schránka zpráv,
  registrace a seznamy zařízení, obalená tajemství, žádosti 2FA, schvalovací a registrační stránky.
- **Škálovatelnost:** relay uzly jsou **bezstavové**, běží jich N za nginx / vyvažovačem; veškerý
  stav je v **Redisu** (jediná databáze):
  - *trvalé:* uživatelé, zařízení, podepsané seznamy, kontakty, obalená tajemství – Redis
    s perzistencí na disk (**AOF + RDB**, po restartu se načte); pro registr `appendfsync always`
    (zapisuje se málo), pro zbytek `everysec` (při pádu nejvýš 1 s zápisů);
  - *dočasné s TTL:* přítomnost a umístění řídicích spojení (který uzel drží které zařízení),
    5minutové okno registrace, čekající žádosti a schválení, limity;
  - *schránka:* Redis Streams na zařízení, TTL 30 dní, strop velikosti;
  - *směrování mezi uzly:* Redis pub/sub – žádost přijde na uzel A, cílové zařízení drží řídicí
    spojení na uzlu B → A pošle pozvánku přes pub/sub, B ji předá, druhá noha spojení se připojí na
    uzel A s jednorázovým tokenem (vyvažovač ho směruje), A proudy spojí.
  - Redis jako cluster (škálování) nebo s replikou a Sentinelem (dostupnost); klient Redisu
    v `ithaca-lib` přes port `kv` (adaptér hiredis).
- **Media relay** (UDP pro apssh media) jako samostatně škálované uzly, přidělované při navázání.
- **`access-manager`** – identita uživatele a TOTP (Python, kontejner); relay je jeho aplikace
  s klíčem aplikace, autorizaci rozhoduje relay.
- Vše za hostitelským nginx (TLS :443, nouzově :80), kontejnery podle pravidel hostitele
  `CONTAINER-RULEZ` (mimo repo); v dokumentaci zástupná jména (`relay.example.org`).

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

## B2. Politika schválení (nad A5)

- Každé příchozí spojení: **zeptat se u počítače** (panel: kód, zařízení, odkud, 60 s; Povolit jen
  klikem; „Zamítnout a blokovat 15 min“) – a když tam nikdo není (zámek, před přihlášením, 30 s bez
  odpovědi) a je zapnutý **ATAP**, **vyžádat 2FA** (TOTP v terminálu volajícího).
- Volitelně politika *vždy 2FA* (identita + TOTP i u obsazeného počítače).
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

Před přihlášením schvaluje jen 2FA (ATAP); přihlásí se uživatel sám (hesla apssh nezná). Služba
je co nejmenší, **fuzzing apssh obalu je podmínka vydání**; služba ↔ agent jen definované zprávy
s kontrolou identity. Instalace se správcem (pkg / MSI), podepsané.

## B5. GUI

Okno (`ithaca-lib` `view`/`gui`, vzor `ithaca-legacy-wlib/app/gui`), ikona v liště / oznamovací
oblasti. Záložky: Spojení (kanály, **přepis** přes `term` s maskováním při vypnutém ECHO), Historie,
Profil, Zařízení, Most, Disky, **Chat** (je-li zapnutý), Sítě, Služba (stav, ATAP), Nastavení (port, odkud přijímat, mapování
kláves – placeholder, displej, oprávnění OS).

## B6. Disky (nad A8)

- **Trezor** ve formátu Cryptomator (obsah AES-256-GCM, jména AES-SIV); hlavní klíč = sdílené
  tajemství uživatele `secret("apssh", "vault")` (A8): obalené pro každé zařízení, služba ho vydá po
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

- **S kým:** vlastní zařízení (poznámky a soubory mezi Macem a PC) a **přátelé = kontakty** (A4) –
  pozvánka adresou `petr@example.org` nebo QR, porovnání kódu bezpečnosti, nebo **„Přidat přítele
  v okolí“** v LAN (A12) – i bez účtu a bez internetu (místní režim).
- **Jak:** `send(peer, "chat", zpráva)` (A7) – doručí se na všechna zařízení příjemce i na ostatní
  zařízení odesílatele, i offline; kdo je zrovna online, ten si píše živě kanálem `chat.messages`
  (A6). Přílohy přes ithaca-drive / disky (odkaz, šifrované).
- **Politika (A5):** nový kontakt → *zeptat se* + porovnání kódu bezpečnosti; zprávy od kontaktu →
  *povolit*; od neznámých → nic (pozvánku lze přijmout, nebo zahodit; volitelně „nepřijímat
  pozvánky“).
- **Oddělení od vzdáleného přístupu:** kontakt z chatu se **nedostane** ke shellu, ploše ani diskům –
  vzdálený přístup dál jen pro vlastní zařízení (politika apssh, kap. B1).
- **Okno:** záložka / panel Chat (konverzace, kontakty, stav svícení); ikona v liště ukazuje
  nepřečtené zprávy jen když je chat zapnutý.
- **Historie:** v zařízení šifrovaná; záloha přes `secret("chat", "history")` (A8).
- Telefony později (chatová aplikace pro iOS / Android nad stejným API). Co chatu v protokolu
  zatím chybí (deferred): skupiny (MLS), dopředná bezpečnost zpráv (double ratchet), push pro
  probouzení telefonů.

---

# Část D – realizace

## D1. ithaca-lib

| Komponenta | Vrstva | Co dá | Adaptéry |
|---|---|---|---|
| `apssh` | A (nová) | protokol: služba, identita, žádosti, spojení, kanály, zprávy, tajemství; API A10; klient i server | nad `secure`, `ssh`, `tunnel`, `crypto`, `kv` |
| `secure` | A | apssh obal, obal relay | nad `crypto` |
| `ssh` | A | SSH server i klient bez vlastní politiky | libssh nad mbedTLS |
| `tunnel` | A | transport 443/80, proxy, obnova relace | WinHTTP · CFNetwork; serverová strana pro relay |
| `crypto` | A | AEAD, ECDH P-256, X25519, Ed25519, HKDF, AES-KW/SIV, scrypt, identita v čipu | mbedTLS (PSA) · CryptoKit, Secure Enclave · CNG, TPM |
| `kv` | A (server) | klient Redisu pro relay | hiredis |
| `net` | A | sítě, rozhraní, TCP/UDP | BSD · Winsock |
| `discovery` | A | hledání v LAN (DNS-SD / mDNS, UDP multicast), měnící se identifikátory | dns_sd (Bonjour) · DnsServiceBrowse / Register (Windows) |
| `bridge`, `screen`, `video`, `input`, `clipboard`, `audio` | B | most | viz B3 |
| `term`, `process`, `desktop`, `fsmount`, `clouddrive`, `gui` | B | přepis, shell, lišta, služba, disky, okno | viz B4–B6 |

`ithaca-lib` je overlay nad HW a OS (offload kryptografie a sítě do čipu / OS bez změny aplikace);
změny a nové funkce knihovny jsou povolené. Pravidla stavby knihovny platí (port + adaptér, vrstvy
jen dolů, dokumentace a formáty s verzí, GUI nikdy nečeká, agent = jeden úkol, do `main` jen
koordinátor).

## D2. Repozitář a sestavení

```
apssh/
  app/      aplikace apssh (GUI, agenti, služba) – vrstva B
  relay/    nasazení apssh-relay (binárka z ithaca-lib), nginx, Redis, kontejnery
  drive/    ithaca-drive (kontejner)
  docs/     spec, protokoly, stránka
  apssh-run.sh / apssh-run.ps1
```

Protokol (vrstva A) žije v `ithaca-lib`, `apssh` repo obsahuje aplikaci a nasazení služby. Licence
Apache-2.0. Repo je veřejné → zástupná jména serveru.

## D3. Spiky

S1 schválení uvnitř přihlášení (klik i TOTP) u ssh/git/VS Code · S4 libssh + mbedTLS · S6 apssh obal
(zlaté vektory, fuzzing) · S7 WebSocket přes nginx · S9 Windows libssh + ConPTY · S10 okno ithaca-lib
na Windows · S11 identita v čipu, offload · S13 latence obrazu · S14 vstup · S15 zvuk · S16 služba
a agenti · S17 průchod sítěmi · S12 / S18 / S19 disky · S20 identita v čipu a Noise vs. TLS ·
**S21 škálování relay: Redis cluster, pub/sub mezi uzly, směrování druhé nohy, perzistence AOF** ·
**S22 API vrstvy A na referenčním chatu (testovací aplikace v testech knihovny)** · **S23 vazba do Pythonu: nanobind vs. cffi nad C API, asyncio** · **S24 hledání v LAN: DNS-SD na macOS a Windows, multicast, izolace klientů, firewall, párování kódem** · S8 hole punching.

## D4. Milníky

- **M1 – MVP:** vrstva A: registrace (e-mail, QR, 5 min), identita v čipu, přidání zařízení,
  žádosti a 2FA, spojení a kanály (SSH), transport napřímo a 443 + proxy, relay z `ithaca-lib`
  s Redisem; vrstva B: apssh na macOS a Windows, shell, sftp, přepis, vzdálená plocha (TCP).
- **M2:** apssh-svc a agenti (před přihlášením, UAC), zvuk, schránka, apssh media (UDP), další cesty
  transportu, zprávy a schránka (A7), mapování kláves.
- **M3:** sdílená tajemství (A8) a disky (trezor, Google Disk, ithaca-drive); kontakty (A4)
  a **vestavěný chat** (vlastní zařízení a přátelé, volby svícení), **hledání a párování v LAN,
  místní režim bez služby**.
- **M4:** passkey (fáze 2), hole punching, škálování relay na víc uzlů v provozu (S21 ověřeno už v M1).

## D5. Otevřené otázky

Viz samostatná sekce **Otevřené otázky** na konci dokumentu.

---

# Otevřené otázky

| # | Otázka | Stav / návrh |
|---|---|---|
| O1 | **Vlastní zařízení v místním režimu:** bez účtu u služby neexistuje „stejný uživatel“, takže v LAN bez služby jde spárovat jen **přítele**, ne vlastní zařízení. | otevřené – možnosti: přijmout jako omezení; nebo „místní uživatel“ = uživatelský klíč vytvořený bez služby a spárování vlastních zařízení kódem v LAN, při registraci se klíč připojí k účtu |
| O2 | **Mapování kláves** – obsah sekce v Nastavení. | placeholder |
| O3 | **Identita v čipu a apssh obal** – Noise XX s klíčem podepsaným čipem, nebo TLS 1.3 s klíčem v čipu. | rozhodne stavitel (S20) |
| O4 | **Síťová pravidla hostitele** pro relay (UDP, Redis, `access-manager`, SMTP). | ověřit proti `CONTAINER-RULEZ` |
| O5 | **Doplnit do `access-manager`:** samoobslužná registrace s e-mailem, stránka s QR, záložní kódy, účely ověření. | k návrhu v repu `access-manager` |
| O6 | **Algoritmus uživatelského klíče identity** (software, není v čipu): Ed25519, nebo P-256 kvůli jednotnosti. | rozhodne stavitel |
