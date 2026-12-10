# apssh – návrh (v8, platný stav)

**apssh = Autumn Partials SSH.** Tento soubor popisuje jen **platný stav** návrhu. Proč je co tak,
je v [decisions.md](decisions.md) (deník rozhodnutí), co je záměrně odložené, je
v [deferred.md](deferred.md). Starší verze návrhu jsou v `docs/archive/`; přehledová stránka je
[`docs/architektura.html`](../architektura.html).

Stav: v8 k finálnímu schválení, 2026-12-10.

## 1. Záměr

Chci se mezi svými počítači (Mac, PC s Windows) dostat z kteréhokoli na kterýkoli – shell, vzdálená
plocha, později i sdílené disky – pod vlastní kontrolou:

- **každé spojení se schvaluje** – lokálně na přijímajícím počítači, nebo (je-li to na něm zapnuté)
  TOTP kódem přes vlastní server;
- funguje **doma v LAN i odkudkoli**, i přes firemní sítě a proxy (vše přes 443);
- vlastní server (relay) **nikdy nevidí obsah** komunikace ani uložených souborů;
- na každém počítači běží **tatáž aplikace `apssh`** v režimu **volající** nebo **přijímající**; relace
  končí v nativním shellu (macOS zsh, Windows PowerShell) – jde o protokol, ne o shell;
- po navázání je `apssh` **transparentní most** mezi dvěma systémy: obrazovka s ovládáním, zvuk,
  schránka – co smí, určuje lokální politika každé strany;
- **SSH je jádro** řešení (přihlášení, schválení, shell, sftp, tunely, most) – vždy uvnitř vlastního
  šifrovaného obalu (apssh protokol);
- síť, protokoly a vše, co sahá na OS a HW, je v naší knihovně
  [`ithaca-lib`](https://github.com/alchy/ithaca-lib); aplikace řeší princip.

## 2. Cíle, necíle, antycíle

**Cíle**
- Spojení bez platné identity počítače nebo z rozhraní mimo politiku „odkud přijímat“ se zahodí
  ještě před SSH.
- Žádné spojení se nedostane k shellu, souborům, tunelu ani mostu, dokud není schválené (kap. 7.4).
  Bez odpovědi do limitu se zavře (výchozí = zamítnuto).
- V GUI je seznam živých spojení a kanálů, každou relaci jde rozbalit a vidět přepis; spojení
  i kanál jde ukončit.
- `ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code Remote-SSH fungují přes
  `ProxyCommand apssh call <profil>` jako proti OpenSSH (VS Code: delší `connectTimeout`).
- Projde omezenými sítěmi (TCP 443, HTTP proxy, inspekce TLS) – kap. 6.5.

**Necíle** – viz [deferred.md](deferred.md) (Linux a Android, přímé sdílení složek, webové rozhraní,
MIDI, mikrofon, push, …). Dále: přihlášení heslem, jiný uživatel než ten, pod kterým `apssh` běží,
X11, `ssh -w`, certifikáty OpenSSH.

**Antycíle (selhání, i kdyby to „fungovalo“)**
- Neschválené spojení cokoli způsobí (kanál, tunel, `tcpip-forward`, agent, sftp, most).
- Služba mostu běží, aniž by ji lokální politika dané strany povolila; vzdálené ovládání nejde
  lokálně okamžitě přerušit; sdílení probíhá bez viditelného indikátoru.
- Relay, `access-manager` nebo `ithaca-drive` vidí obsah relací nebo souborů.
- Hlavní klíč trezoru nebo soukromý klíč počítače jde po síti v čitelné podobě.
- GUI zamrzne kvůli síti nebo protokolu (vlákno GUI nikdy nečeká).
- Výstup aplikace rozbije `scp`/`sftp`/`rsync`; hesla z přepisů skončí na disku nebo v logu.
- Kód `apssh` obsahuje síťový stack, protokol nebo volání OS (patří do `ithaca-lib`).

## 3. Omezení

- **Platformy:** macOS 26 (Apple Silicon) a Windows 11 (x64). Linux a Android později.
- Vestavěný OpenSSH (macOS i Windows) se nepoužívá a nemění.
- **Instalace se správcem** (služba, kap. 9); síťová služba s nejmenšími nutnými právy, GUI a relace
  pod uživatelem.
- Repozitář `github.com/alchy/apssh` je **veřejný**: nic tajného ani konkrétní infrastruktura do Gitu –
  v dokumentaci zástupná jména (`relay.example.org`, `<server>`), skutečné hodnoty v neveřejné
  konfiguraci.
- **Licence Apache-2.0** (aplikace, relay, ithaca-drive). libssh (LGPL-2.1) je v pořádku – zdroje
  jsou veřejné.
- Pravidla `ithaca-lib` (kap. 12.2); změny, opravy a nové funkce knihovny jsou povolené – co
  `apssh` potřebuje, jde do knihovny, ne do obcházek v aplikaci.
- Cizí knihovny pevně v `ithaca-lib/3rd-party/`, build nic nestahuje; sestavení odstíní
  `apssh-run.sh` / `apssh-run.ps1`.
- Identifikátory anglicky, komentáře v kódu česky bez diakritiky, dokumentace česky s diakritikou.

## 4. Části systému

```
 Mac / PC: apssh                                   server <server> (rootless podman za nginx :443/:80)
 ┌──────────────────────────────────────┐          ┌───────────────────────────────────────────┐
 │ apssh-svc   síť, apssh protokol,      │  443/80  │ apssh-relay    proxy, registrace, ATAP     │
 │             spouští agenty            │◄────────►│ access-manager identita uživatele (TOTP)   │
 │ agent       GUI, politika, SSH, most  │          │ ithaca-drive   úložiště šifrovaných souborů │
 │ agent plochy přihlašovací obr., UAC   │          └───────────────────────────────────────────┘
 └──────────────────────────────────────┘
        ▲ direct: TCP/UDP :2022 (LAN, VPN, přesměrovaný port)
        ▼
 druhý Mac / PC: apssh
```

| Část | Co to je |
|---|---|
| `apssh` | jedna aplikace pro macOS a Windows; režim **volající** (vlastní terminál a okno plochy, nebo `ProxyCommand`) a **přijímající** (SSH server se schválením, přepisem a profilem); oba režimy současně |
| `apssh-svc` + agenti | rozdělení `apssh` podle práv (kap. 9) |
| `apssh-relay` | kontejner na serveru: spojuje šifrované proudy, registrace počítačů, schvalovací stránka ATAP; implementace libovolná (návrh Python) |
| `access-manager` | naše komponenta ([alchy/access-manager](https://github.com/alchy/access-manager)): identita uživatele (TOTP), skupiny, realmy; vrací verdikt, ne session |
| `ithaca-drive` | kontejner na serveru: úložiště šifrovaných souborů (kap. 11.3) |
| `ithaca-lib` | naše knihovna: síť, protokoly, kryptografie, OS a HW (kap. 12) |

## 5. Identita a klíče

### 5.1 Identita počítače

Každý počítač má **jednu identitu**: pár klíčů **P-256**, jehož soukromý klíč se vytvoří a žije
**jen v čipu** (Secure Enclave na Macu, TPM na PC) a nikdy ho neopustí. Touto identitou se počítač
prokazuje **všude**:

- v SSH – jako klíč hostitele (přijímající) i klíč klienta (volající), typ `ecdsa-sha2-nistp256`
  (OpenSSH i libssh ho podporují);
- v apssh protokolu (kap. 6.2) a vůči `apssh-relay` (kap. 6.3);
- pro trezor dat – obalení hlavního klíče (kap. 11.1).

N počítačů = N identit (žádné klíče pro dvojice počítačů). Veřejné klíče a otisky registrovaných
počítačů zná každý registrovaný počítač i relay.

### 5.2 Uživatel

Uživatel je identita v `access-manager` (TOTP autentikátor v telefonu, realm podle domény relay).
Ověřuje se jí při registraci počítačů, ve webovém rozhraní relay a při schválení ATAP. Na počítači
je uživatel současně účet OS, pod kterým `apssh` běží (`j` schvaluje jen `j`).

### 5.3 První počítač: registrace uživatele

Požadavek uživatele (2026-12-10):

1. Po instalaci se `apssh` zeptá na **e-mail** a ukáže **kód registrace** (např. `7319`).
2. `access-manager` pošle na e-mail **odkaz** (jednorázový, krátká platnost).
3. Odkaz otevře stránku na relay; stránka ukáže kód registrace k porovnání a teprve po kliknutí
   (POST – poštovní skenery odkazy samy otevírají) zobrazí **QR kód pro spárování** autentikátoru
   (TOTP, párovací token `access-manager`).
4. Uživatel QR naskenuje do autentikátoru v telefonu.
5. Od spárování se musí **do 5 minut připojit první počítač** (`apssh` dokončí registraci TOTP
   kódem a odešle identitu počítače); jinak se spárování i rozpracovaná registrace zneplatní
   a začíná se znovu.
6. **Spárovaný QR je z `access-manager` dál nepřístupný** (párovací token zaniká prvním úspěšným
   přihlášením – vlastnost `access-manager`).

Samoobslužná registrace s e-mailem a stránka s QR na relay jsou požadavky na `access-manager`
a relay (doplnit do `access-manager`, změny jsou povolené).

### 5.4 Přidání dalšího počítače (jeden obřad)

1. Na novém počítači: `apssh` vytvoří identitu v čipu a zobrazí její **otisk** (např. `3F2A-91C0-…`).
2. Registrace u relay: přihlášení uživatele (TOTP přes `access-manager`) a odeslání veřejného klíče.
3. **Potvrzení na už registrovaném počítači:** ukáže se žádost „nový počítač *notebook*, otisk
   3F2A-91C0-…“, uživatel porovná otisk s novým počítačem a potvrdí. (První počítač: kap. 5.3.)
4. Potvrzující počítač **podepíše** identitu nového počítače a doručí mu, co potřebuje, **zamčené
   pro jeho identitu**: obalený hlavní klíč trezoru, seznam registrovaných počítačů, sdílené
   nastavení.
5. Ostatní počítače se o novém dozví přes relay (podepsaný seznam) – relay sám počítač přidat
   nemůže, protože nemá podpisový klíč žádného registrovaného počítače.

Porovnání otisku brání tomu, aby napadený relay podstrčil vlastní klíč. Přenos přes USB / QR
(export a import) zůstává **volitelnou** cestou pro ty, kdo síti nevěří.

**Odebrání počítače:** odvolání na kterémkoli registrovaném počítači nebo na stránce relay
(TOTP) – podepsaný seznam bez něj, smazání jeho obalených kopií a nabídka rotace hlavního klíče.

### 5.5 Dva faktory všude: počítač + telefon

Návrh uživatele (2026-12-10), rozpracovaný a začleněný: všechny citlivé kroky jsou **2FA** –
**počítač** (identita v čipu, nejde zkopírovat) **a telefon** (TOTP z autentikátoru, ověřuje
`access-manager`).

| Krok | 1. faktor – počítač | 2. faktor – telefon |
|---|---|---|
| registrace uživatele a prvního počítače | identita v čipu | spárování TOTP (kap. 5.3) |
| přidání dalšího počítače | identita nového + potvrzení na stávajícím | TOTP (kap. 5.4) |
| **připojení na cílový počítač** | identita volajícího (apssh protokol, SSH) | **TOTP v přihlášení** (kap. 7.3) – nebo kliknutí u cíle |
| **odemčení trezoru** (disky) | čip rozbalí obalený hlavní klíč | **relay obalenou kopii vydá až po TOTP** (kap. 11.1) |
| odebrání počítače, změna ATAP | registrovaný počítač nebo stránka relay | TOTP |

**Proč TOTP nešifruje klíče, ale hlídá bránu:** kód má 6 číslic (milion možností) a každých 30 s
se mění – klíč zašifrovaný kódem by šel offline uhodnout okamžitě a stálý klíč z měnícího se kódu
nevznikne. TOTP je navíc symetrický: kdo ho ověřuje, drží tajemství autentikátoru. Proto ho
**ověřuje jen `access-manager`** (strana, která drží tajemství) a TOTP **otevírá bránu** u strany,
která něco drží (relay vydá krabičku, cíl pustí spojení) – tajemství TOTP se na počítače
**nekopíruje** (kompromitace jednoho počítače by jinak vyzradila druhý faktor pro všechny).

- **Bez spojení se serverem** TOTP ověřit nejde → zbývá schválení kliknutím u cílového počítače;
  trezor jde otevřít jen v rámci offline doby (kap. 11.1).
- **Fáze 2:** místo TOTP passkey (WebAuthn) v telefonu – podpis výzvy ověří cílový počítač sám,
  takže druhý faktor nezfalšuje ani napadený `access-manager`.
- Volitelně (S11): použití identity v čipu podmíněné přítomností uživatele (Touch ID / Windows
  Hello) pro nejcitlivější kroky (potvrzení nového počítače, rotace hlavního klíče).

### 5.6 Klíč a apssh protokol (rozhodne stavitel)

apssh protokol stojí na Noise, který standardně podporuje jen X25519 / X448, kdežto čip umí P-256.
Spojení identity v čipu s protokolem rozhodne stavitel spikem S20; varianty:
- **Noise XX s X25519 klíčem počítače podepsaným identitou v čipu** (klíč X25519 na disku zamčený
  čipem, v paměti jen za běhu; standardní Noise, kořen důvěry v čipu);
- **TLS 1.3 se vzájemným ověřením klíčem P-256 přímo v čipu** (mbedTLS + PSA ovladač).

## 6. Vrstvy, protokoly a transport

### 6.1 Tři vrstvy

```
direct:       volající ══ apssh protokol (identity počítačů) ═══════════════════► přijímající
                 └──── SSH (identity počítačů, profil, schválení) ─────────────────┘

device2relay: volající ══ obal relay ══► apssh-relay ◄══ obal relay ══ přijímající
                 └──── apssh protokol (od konce ke konci) ──────────────────────────┘
                 └──── SSH (od konce ke konci) ─────────────────────────────────────┘
```

- **vrstva 1 – obal relay:** kdo smí na relay; ověření identitou počítače (registrace). Jen přes relay.
- **vrstva 2 – apssh protokol:** šifrovaný obal od konce ke konci mezi dvěma počítači; relay ho nezná.
- **vrstva 3 – SSH:** beze změny; uvnitř vždy apssh protokol (samostatné SSH na portu 22 není).

### 6.2 apssh protokol

- Prolog `apssh/1` + id počítače v otevřené podobě; vzájemné ověření identitami (kap. 5.6).
- Neznámá nebo odvolaná identita → zavřít bez odpovědi; port se neprozradí ani SSH bannerem.
- Rámce: délka + šifrovaný blok; obnova relace (token relace) pro znovupřipojení přes proxy.
- Odvozené klíče (HKDF) pro apssh media (kap. 8.3).
- Formát `docs/protocols/apssh-protocol.md` s číslem verze; implementace `ithaca-lib` (`secure`),
  relay se testuje zlatými vektory.

### 6.3 Varianty spojení

- **direct (device2device):** volající → přijímající napřímo na **port 2022** (LAN, VPN, přesměrovaný
  port). Jediný vstup přijímajícího. **Odkud přijímat:** *jen důvěryhodné sítě* (výchozí) / *+ VPN* /
  *všechna rozhraní*.
- **device2relay:** oba se připojují **ven** na `apssh-relay` (přijímající drží trvalé řídicí spojení),
  relay podle registrace a párování spojí proudy bajt po bajtu. Relay vidí jen metadata (kdo, kdy,
  jak dlouho, objem, IP) – napadený relay nemůže číst ani se vydávat za počítač, jen blokovat.
- `apssh call domov` zkouší direct s krátkým limitem a souběžně relay (kap. 6.5).

### 6.4 Důvěryhodné sítě

Identita sítě = jméno + IPv4 rozsah + IPv6 prefixy + MAC brány; ručně jde přidat i síť, na které
počítač ještě nebyl (bez MAC brány = „jen podle rozsahu“, nabídka připnout bránu). Počítají se
rozhraní `en*` / fyzická; VPN (`utun*`, WireGuard) podle volby; link-local a `fe80::` ne. Změna sítě
→ nová spojení se odmítají, dokud se síť nevyhodnotí; běžící zůstávají, označená.

### 6.5 Průchod omezenými sítěmi

Obě nohy k relay jdou ven jako běžný webový provoz. Žebříček transportů (zkouší se souběžně,
drží se první funkční, na pozadí se hledá lepší):

| # | Cesta | Kdy |
|---|---|---|
| 1 | direct TCP (+ UDP) :2022 | přijímající je dosažitelný |
| 2 | relay: WebSocket přes TLS :443 | běžné sítě |
| 3 | relay přes HTTP proxy: `CONNECT relay:443` (systémová proxy, PAC/WPAD, ověření přes OS – NTLM/Kerberos) | firemní sítě |
| 4 | relay: tunel v HTTP/2 / HTTP/3 (RFC 8441, MASQUE `CONNECT-UDP`) | proxy pouštějí jen HTTP/2–3 (po MVP) |
| 5 | relay na TCP :80: WebSocket bez TLS nebo dlouhé dotazování | poslední záloha (po MVP) |

- **Inspekce TLS po cestě nevadí:** vnější TLS je jen dopravní obal, ověřuje se proti systémové
  důvěře (firemní CA), **bez pinování**; důvěra stojí na identitách ve vnitřních vrstvách. Malé
  rámce, keepalive, obnova relace.
- Provoz je skutečné TLS a HTTP/WebSocket, **nic se nepřestrojuje** za jiný protokol a nepoužívá se
  domain fronting.
- Implementace: `ithaca-lib` `tunnel`; formát `docs/protocols/apssh-tunnel.md`.

## 7. Spojení a schválení

### 7.1 Tok spojení

1. Přijetí TCP na :2022 (direct, podle „odkud přijímat“) nebo spojení předané řídicím spojením relay.
2. apssh protokol: identita volajícího musí být registrovaná a neodvolaná.
3. SSH handshake s termínem; jméno = uživatel `apssh` a aktivní uživatel konzole (nebo kap. 9 před
   přihlášením); klíč = identita registrovaného počítače + povolený v profilu.
4. **Schválení uvnitř přihlášení** (keyboard-interactive bez otázek s textem
   `apssh: čekám na schválení… kód 4821`) – dokud nepřijde, spojení není ověřené a protokol zakáže
   kanály i globální požadavky (spike S1: `BatchMode=yes`, git, VS Code).
5. Přihlášeno: ikonka bliká, spojení v seznamu; další kanály se neschvalují, ale každý projde
   profilem a politikou mostu.
6. Strop souběžných neověřených spojení, termíny, `MaxAuthTries`, slučování zahozených v historii.

### 7.2 Panel schválení

Nativní plovoucí panel nad vším (všechny plochy, zvuk, upozornění v Docku / hlavním panelu): kód
žádosti, počítač (jméno, otisk), IP a síť nebo „přes relay“, uživatel, verze klienta (escapovaná),
odpočet 60 s. Jedna žádost, další ve frontě; Povolit jen klikem (vstup ~1 s ignorován); „Zamítnout
a blokovat 15 min“. Rozhodnutí vázané na náhodné id žádosti.

### 7.3 Schválení telefonem (ATAP)

**ATAP (apssh-relay Access Token Approval)** – volba na přijímajícím počítači *„Povolit apssh-relay
Access Token Approval“*, **výchozí vypnuto**. Bez ní se spojení schválí **jen kliknutím u cíle**.
Se zapnutou volbou je druhým faktorem připojení **TOTP z telefonu** (kap. 5.5):

- **Kód rovnou v přihlášení (výchozí cesta ATAP):** volající vidí v terminálu
  `apssh: zadej kód z telefonu (TOTP):`; kód jde uvnitř SSH (keyboard-interactive) k cílovému
  počítači a ten ho řídicím spojením ověří u `access-manager`
  (`authenticate(user, {"totp": …}, purpose="connect")` → verdikt); relay je aplikace
  `access-manager` s klíčem aplikace. Hodí se, když u cíle nikdo není (zámek, cesty, před
  přihlášením).
- **Kdy se ptát (politika na cíli):** *jen když nikdo neodpoví panelu / je zamčeno* (výchozí po
  zapnutí ATAP), nebo *vždy* (každé spojení = identita + TOTP, i když u cíle někdo sedí).
- **Schvalovací stránka relay** zůstává jako alternativa (např. když volající nemá terminál):
  kód žádosti 4821 k porovnání, TOTP + **Povolit** (POST); volitelné upozornění e-mailem – odkaz sám
  nic neschválí.
- Limit 5 min, strop pokusů (3 špatné kódy → žádost zamítnuta a klíč volajícího blokován 15 min).
- Relay se ani se schválením dovnitř nedostane (nemá identitu počítače).
- **Fáze 2:** passkey (WebAuthn) v telefonu podepíše výzvu (id žádosti) a cíl podpis ověří sám.

### 7.4 Profil

Výchozí a jediný profil je účet aplikace: zaškrtávátka shell, příkazy, sftp/scp, `-L`, `-D`
(zapnuto), `-R`, `-A`, most, ukládání přepisů (vypnuto). Co profil nepovoluje, SSH odmítne
(`administratively prohibited`). Funkce SSH: shell s pty (zsh / PowerShell přes ConPTY), `exec`,
prostředí (od klienta jen `LANG`, `LC_*`), sftp, `-L`/`-D`, `-R` jen 127.0.0.1 a ne pod 1024, `-A`
v soukromé složce, keepalive, multiplexing. Relace bez zděděných fd/handle, každá ve vlastní
skupině procesů / Job Object, bez oprávnění aplikace (macOS: zřeknutí odpovědnosti).

## 8. Most mezi systémy

### 8.1 Princip a politika

Po navázání je `apssh` most: **obrazovka s ovládáním, zvuk, schránka**, oběma směry. Volající /
přijímající rozhoduje jen o navázání. Každá strana má **lokální politiku** pro každý protějšek:
příchozí (co dovolím) a odchozí (co si beru); služba běží, jen když ji jedna strana nabízí a druhá
chce. Hodnoty *povolit / zeptat se / zakázat*; výchozí: obrazovka, zvuk a ovládání *zeptat se*,
schránka *zakázat*. Indikátor na obou stranách, jedním klikem ukončit; nouzová brzda ovládání
(lokální pohyb myši, zkratka).

### 8.2 Kanál

SSH subsystém `apssh-bridge@autumnpartials.com` s vlastním multiplexem (proudy otevírá kterákoli
strana, priority input > control > clipboard > audio > screen, řízení toku). Formát
`docs/protocols/apssh-bridge.md`.

### 8.3 Obraz, zvuk, vstup, schránka

- **Obrazovka:** snímání (ScreenCaptureKit / Windows.Graphics.Capture), HW kódování H.264/HEVC
  (VideoToolbox / Media Foundation, záloha openh264), režim nízké latence; okno plochy v `apssh`
  (škálování, celá obrazovka, displeje).
- **Vstup:** CGEvent (oprávnění Zpřístupnění) / `SendInput`; nese fyzický kód klávesy i znak.
  **Mapování kláves** – sekce v Nastavení, zatím placeholder (profily Mac ↔ PC, Cmd ↔ Ctrl,
  rozložení, zachytávání zkratek).
- **Zvuk** (systémový zvuk sdílející strany): Windows WASAPI loopback přes miniaudio, macOS Core
  Audio process tap nebo ScreenCaptureKit; Opus 10 ms; přehrávání stávajícím `audio` z `ithaca-lib`;
  synchronizace s obrazem.
- **Schránka:** text, RTF/HTML, obrázky; citlivé položky (správci hesel) se nepřenášejí.
- **Transport:** v MVP proudy v mostě (SSH/TCP). Pak **apssh media** – vlastní tenký protokol přes
  UDP (šifrování jako WireGuard klíči z apssh protokolu, FEC Reed-Solomon, bez opakování, intra
  refresh, řízení toku podle zpoždění, vstup s redundancí; cíl pod 30 ms v LAN), přes relay UDP
  port, záloha TCP. Formát `docs/protocols/apssh-media.md`.
- Meze OS: zabezpečenou plochu (UAC, zámek, přihlašovací obrazovka) obsluhuje agent plochy (kap. 9).

## 9. Služba a agenti

Rozhodnutí: připojit jde i **po restartu před přihlášením**, ovládat i zamčenou obrazovku, UAC
a okna správce.

| Část | Běží jako | Dělá | Nedělá |
|---|---|---|---|
| `apssh-svc` | Windows služba (LocalSystem; virtuální účet, kde to jde) · macOS LaunchDaemon | naslouchání :2022, řídicí spojení s relay, apssh protokol, spouštění agentů do správné relace / plochy, předání spojení | GUI, politika, SSH a most (jen předá proud) |
| agent v relaci | uživatel (Windows `CreateProcessAsUser` do aktivní relace · macOS LaunchAgent) | GUI, panel, politika, SSH server, shell, most | nic s právy správce |
| agent plochy | Windows SYSTEM na ploše Winlogon · macOS LaunchAgent v kontextu LoginWindow | jen snímání obrazovky a vstup na zabezpečené / přihlašovací ploše | shell, soubory, schránka, politika |

- **Před přihlášením:** není agent v relaci → schválení jen **ATAP** (je-li zapnutý), jinak se
  spojení nenaváže; po schválení služba spustí agenta plochy a most ukáže přihlašovací obrazovku;
  přihlásí se uživatel sám (hesla `apssh` nezná ani neukládá), pak relaci převezme agent v relaci.
- **Dopad napadení (poctivě):** služba s nejvyššími právy zpracovává síťový vstup do konce apssh
  protokolu → co nejmenší kód, parsování SSH a mostu až v agentech, **fuzzing apssh protokolu je
  podmínka vydání**, služba ↔ agent jen definované zprávy přes místní kanál s kontrolou identity
  (PID, uživatel, podpis kódu).
- Instalátor se správcem (pkg / MSI), vše podepsané; jediná instance agenta v relaci.

## 10. GUI

Okno `apssh` (stejné na macOS i Windows, `ithaca-lib` `view`/`gui`), ikona v liště / oznamovací
oblasti (šedé = nenaslouchá, plné = naslouchá, bliká = někdo připojený, výrazné = žádost / chyba).

Záložky: **Spojení** (živá spojení, kanály, přepis), **Historie**, **Profil**, **Počítače**
(registrované počítače, otisky, přidat / potvrdit / odebrat, cesta direct / relay), **Most**
(politika pro protějšky), **Disky** (trezor, Google Disk, ithaca-drive), **Sítě**, **Relay** (adresa,
stav řídicího spojení, ATAP), **Nastavení** (port a odkud přijímat, mapování kláves – placeholder,
displej, oprávnění OS, spouštění po přihlášení).

**Přepis relace:** výstup přes emulátor terminálu (`term`, libvterm) včetně celoobrazovkových
programů, scrollback, přetáčení a hledání; vstup jako escapované bajty, **maskovaný při vypnutém
ECHO**; strop se značkou „zkráceno“; na disk jen se zaškrtávátkem (soukromá složka, mimo zálohy).
Do logu nikdy obsah relací.

## 11. Disky

### 11.1 Trezor a hlavní klíč

- Data na Google Disku i na ithaca-drive jsou **šifrovaná na počítači**, ve formátu kompatibilním
  s **Cryptomatorem** (vault format 8: obsah AES-256-GCM po 32 KiB, jména AES-SIV, `vault.cryptomator`,
  `masterkey.cryptomator` s AES Key Wrap) – data jdou otevřít i aplikacemi Cryptomator.
- **Jeden hlavní klíč uživatele**, obalený pro identitu každého počítače (ECDH P-256 + HKDF +
  AES-256-GCM); obalené kopie leží u registrace na relay, relay je nerozbalí. Čip nikdy neopustí
  **soukromý klíč počítače** – hlavní klíč si každý počítač ze své obalené kopie rozbalí do paměti.
- Nový počítač dostane obalenou kopii při přidání (kap. 5.4); odebrání → smazání kopie + nabídka
  rotace.
- **2FA pro data (kap. 5.5):** obalené kopie leží jen u relay a relay je vydá **až po TOTP**; počítač
  hlavní klíč drží **jen v paměti** (smaže ho při zamčení, odhlášení a po nastavitelné době).
  Ukradený vypnutý počítač tak sám data neotevře – chybí mu telefon. **Offline doba** (výchozí
  12 h): počítač smí hlavní klíč držet zapečetěný čipem i bez spojení se serverem, aby disky šly
  používat offline; po ní je potřeba TOTP znovu.
- **Vytištěný obnovovací klíč** (slova, formát Cryptomatoru) při založení trezoru; bez něj ztráta
  všech počítačů = ztráta dat.

### 11.2 Google Disk

- Připojení jako **svazek** (macOS, File Provider) / **jednotka G:** (Windows, `fsmount` nebo Cloud
  Files – spike S18). Každý počítač mluví s Google Drive API **přímo** (OAuth pro desktop, PKCE,
  loopback; token jen na počítači, v klíčence / DPAPI). Sdílí se jen nastavení (účet, složky,
  písmeno, offline), šifrované hlavním klíčem u registrace.
- Vlastní projekt Google Cloud ve stavu *In production* (neověřená aplikace; ve stavu *Testing* tokeny
  vyprší po 7 dnech).
- Dokumenty Google jako zástupci (otevře prohlížeč); konflikty = obě verze; v trezoru Google neumí
  náhled ani hledání.

### 11.3 ithaca-drive

- Úložiště na vlastním serveru, připojené stejně (svazek / jednotka I:), **stejný trezor a hlavní
  klíč** – server ukládá jen šifru.
- **Vlastní REST API** (výpis, čtení po rozsazích, obnovitelné nahrávání, přejmenování, koš, změny od
  značky, kvóty, verze) přes 443 a `tunnel`; ověření identitou počítače + uživatelem
  (`access-manager`). Formát `docs/protocols/ithaca-drive.md`; klient `ithaca-lib` `clouddrive`,
  server libovolný (návrh Python). Upozornění na změny řídicím spojením relay.

## 12. ithaca-lib

### 12.1 Komponenty

Nové nebo rozšířené komponenty (port + adaptéry; macOS `.mm`, Windows `.cpp` s Win32):

| Komponenta | Co dá aplikaci | Adaptéry |
|---|---|---|
| `net` | rozhraní, adresy, identita sítě, změny sítě, TCP/UDP | BSD sockety, SystemConfiguration · Winsock, IP Helper |
| `tunnel` | žebříček transportů k relay, CONNECT přes proxy, rámování, obnova relace | WinHTTP/SSPI · CFNetwork (proxy) |
| `crypto` | AEAD, X25519, ECDH P-256, Ed25519, SHA-2, HMAC, HKDF, AES-KW, AES-SIV, scrypt, identita v čipu | mbedTLS (PSA) · CryptoKit, Secure Enclave · CNG, TPM |
| `secure` | apssh protokol a obal relay | nad `crypto` |
| `ssh` | SSH server i klient bez vlastní politiky; pravidla v datech, schválení přes snímek a příkaz | libssh nad mbedTLS |
| `bridge` | multiplex mostu, politika, (později) apssh media | – |
| `screen`, `video` | snímání displejů, HW kodek | ScreenCaptureKit, VideoToolbox · Graphics.Capture, Media Foundation; openh264 |
| `input`, `clipboard` | vstup, schránka | CGEvent, NSPasteboard · SendInput, Win32 |
| `audio` (rozšíření) | loopback, Opus, synchronizace | miniaudio (WASAPI) · Core Audio process tap / ScreenCaptureKit; libopus |
| `term` | emulátor terminálu, `TerminalView` | libvterm |
| `process` (rozšíření) | pty / ConPTY, skupiny / Job Objects, shell uživatele, zřeknutí odpovědnosti | posix_spawn, openpty · ConPTY |
| `desktop` | lišta / oznamovací oblast, panel, oznámení, klíčenka / DPAPI, podpis kódu, instance, služba | AppKit, Security · Shell_NotifyIcon, DPAPI, Authenticode |
| `fsmount`, `clouddrive` | svazek / jednotka, Google Drive, ithaca-drive | File Provider, FSKit · WinFsp / ProjFS / Cloud Files; NSURLSession · WinHTTP |
| `gui` (rozšíření) | běh při skrytém okně, písmo Mono | SDL, ObjC++ |

`ithaca-lib` je **overlay nad HW a OS**: kryptografie a síť se mohou přesunout do HW / OS (CryptoKit,
CNG, TPM, Secure Enclave, offloady síťové karty) bez změny aplikace; do libssh vede offload přes
ovladače PSA v mbedTLS (`3rd-party/` se nemění).

Stávající: `audio`, `midi`, `log`, `view`, `gui`, `tasks`, `io`, `testkit`, `core`, `util`, `hooks`.

### 12.2 Pravidla stavby

Platí pravidla `ithaca-lib` (`docs/architecture.md`, `docs/layers.json`, `docs/guides/`):
port + adaptér (falešná implementace pro testy, ploché C11 rozhraní, jediný soubor s cizím kódem),
vrstvy jen dolů a lint nad `layers.json`, hlavička souboru `@component` `@purpose` `@depends`
`@thread`, chyby hodnotou, vlákno GUI nikdy nečeká, mezi vlákny jen schránka příkazů a snímky
s verzí, žádná zpětná volání ze služby do aplikace, dokumentace `docs/api/<x>.md` se stejným krokem
jako kód, formáty v `docs/protocols/` s verzí. Agent: jeden úkol, vlastní větev a worktree, do
`main` začleňuje koordinátor. Grafika: `view::Ui` a fasáda aplikace; vzor okna nad fasádou je
`ithaca-legacy-wlib/app/gui`.

## 13. Server

Tři kontejnery (rootless podman, systemd, porty jen na 127.0.0.1) za hostitelským nginx (TLS na
:443, nouzově :80), podle pravidel hostitele `CONTAINER-RULEZ` (mimo repo):

- `apssh-relay` – WebSocket + dlouhé dotazování, (po MVP) UDP port pro apssh media; registrace
  počítačů, podepsaný seznam, obalené kopie hlavního klíče, schvalovací stránka ATAP; logy jen
  metadata.
- `access-manager` – identita uživatele (TOTP), REST na 127.0.0.1; relay je jeho aplikace.
- `ithaca-drive` – úložiště šifrovaných souborů, kvóty, koš, verze.

Tajemství (klíč aplikace pro `access-manager`, SMTP) jako tajemství podmana, data v datových
mountech `0600`. K ověření proti pravidlům hostitele: síťová pravidla (UDP port, volání
`access-manager`, SMTP).

## 14. Sestavení

```
apssh/
  app/        C++ aplikace apssh (GUI, agenti, služba), jen ithaca-lib
  relay/      apssh-relay (kontejner) a nasazení
  drive/      ithaca-drive (kontejner) a nasazení
  docs/       návrh, protokoly, příručka
  apssh-run.sh / apssh-run.ps1   jediný vstup: build, test, run, clean, deps
```

`ithaca-lib` se hledá jako v ostatních projektech (`-DITHACA_LIB_DIR` → `$ITHACA_LIB_DIR` →
`~/Projects/ithaca-lib` → cache z GitHubu). Podpis: macOS místní certifikát / Apple Development
(S3), Windows Authenticode; balíček pkg a MSI.

## 15. Testy a spiky

Testy u komponent `ithaca-lib` (falešné adaptéry, `testkit`), end-to-end se skutečným `ssh`
(`ProxyCommand apssh call`) v LAN a přes relay v kontejneru na localhostu, zlaté vektory protokolů
(C++ ↔ relay), fuzzing apssh protokolu, stránky GUI přes `RecordingUi`.

| Spike | Otázka |
|---|---|
| S1 | schválení uvnitř přihlášení u `ssh`, `BatchMode=yes`, git, VS Code |
| S2 | panel a ikona vedle SDL, běh při skrytém okně |
| S3 | podpis: oprávnění macOS přežijí přeložení |
| S4 | libssh + mbedTLS z `3rd-party`: server s tunely, agentem, sftp |
| S5 | relace nedědí oprávnění aplikace (macOS) |
| S6 | apssh protokol: C++ ↔ relay (zlaté vektory) |
| S7 | WebSocket přes nginx: dlouhé spojení, keepalive |
| S9 | Windows: libssh server + PowerShell přes ConPTY |
| S10 | Windows: okno `ithaca-lib`, manifest UTF-8, panel nad vším, SmartScreen |
| S11 | offload krypta: PSA ovladač nad CryptoKit / CNG, identita v čipu |
| S13 | obraz přes most: latence (TCP v MVP, pak apssh media) |
| S14 | vstup: Zpřístupnění, UIPI, rozložení kláves |
| S15 | zvuk: WASAPI loopback, process tap, Opus, synchronizace |
| S16 | služba a agenti: přihlašovací obrazovka, Winlogon, UAC, předání spojení |
| S17 | průchod sítěmi: CONNECT s NTLM/Kerberos, inspekce TLS, HTTP/2, :80 |
| S18 | Google Disk: File Provider, jednotka G:, OAuth |
| S19 | ithaca-drive REST: výkon přes 443 a proxy, obnovitelné nahrávání |
| S20 | identita v čipu a apssh protokol (Noise XX + podpis vs. TLS 1.3) |
| S12 | jednotka na Windows: WinFsp / ProjFS / Cloud Files |

## 16. Etapy a milníky

- **M1 – MVP:** `apssh` na macOS a Windows v obou režimech; identita počítače a obřad přidání;
  apssh protokol + SSH; schválení panelem a ATAP (TOTP přes `access-manager`); shell, sftp, přepis;
  vzdálená plocha s ovládáním přes TCP v mostě; direct v LAN a device2relay přes 443 (WebSocket,
  CONNECT přes proxy); kontejnery `apssh-relay` a `access-manager`.
- **M2 – most a služba:** `apssh-svc` + agenti (před přihlášením, zámek, UAC), zvuk, schránka,
  apssh media (UDP), další cesty žebříčku (HTTP/2–3, :80), mapování kláves.
- **M3 – disky:** trezor (Cryptomator, obalený hlavní klíč, obnovovací klíč), Google Disk,
  ithaca-drive.
- **M4 – posílení:** ATAP fáze 2 (passkey), hole punching (direct přes NAT s pádem na relay).

Pořadí uvnitř milníků a závislosti etap jsou na stránce `docs/architektura.html`.

## 17. Otevřené otázky

- Mapování kláves – obsah sekce v Nastavení (placeholder).
- Identita v čipu a apssh protokol (S20) – rozhodne stavitel.
- Síťová pravidla hostitele pro relay (UDP, `access-manager`, SMTP).
- Linux a Android – později (viz [deferred.md](deferred.md)).
