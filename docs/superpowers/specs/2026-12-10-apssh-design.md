# apssh – SSH server se schvalováním v GUI (návrh)

Stav: návrh v3 k finálnímu schválení, 2026-12-10. Zapracovaná nezávislá review
(`2026-12-10-apssh-review.md`), rozhodnutí uživatele k nim a přesun sítě a SSH protokolu do
`ithaca-lib` (adaptér libssh + mbedTLS).

## 1. Záměr

Chci se na svůj Mac dostat přes SSH, ale pod vlastní kontrolou:

- spojení se přijímá **jen z důvěryhodné lokální sítě**, ke které je Mac právě připojený;
- **každé spojení musím nejdřív schválit** v GUI na Macu, bez výjimky;
- přijaté spojení je v GUI **vidět, včetně přepisu terminálu (vstup i výstup)**;
- SSH server umí **běžné věci jako obecně používaný SSH server** (shell, příkazy, tunely,
  sftp/scp, …);
- přes SSH jde **sledovat obrazovku Macu** v prohlížeči;
- **celá konfigurace je v GUI**;
- aplikace je **abstrakce nad síťovou vrstvou a protokolem**: v kódu `apssh` je princip
  (schvalování, profil, důvěra, přepisy, GUI), ne IPv4/IPv6 ani SSH; podpora pro síť, protokol
  a OS jde do knihovny [`ithaca-lib`](https://github.com/alchy/ithaca-lib) (naše, rozšiřuje se).

Výsledkem je malá aplikace pro macOS (`apssh.app`).

## 2. Cíle, necíle, antycíle

**Cíle**
- Spojení odjinud než z důvěryhodné sítě, ke které je Mac připojený, se zahodí ještě před SSH.
- Žádné spojení se nedostane k shellu, příkazu, souborům, tunelu ani obrazovce, dokud ho uživatel
  v GUI neschválí. Bez odpovědi do časového limitu se spojení zavře (výchozí = zamítnuto).
- V GUI je seznam živých spojení s kanály (terminál, příkaz, sftp, tunely, obrazovka); každou
  relaci jde rozbalit a vidět přepis. Spojení i kanál jde ukončit.
- Klient (`ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code Remote-SSH) nepozná rozdíl proti OpenSSH
  u funkcí z kap. 6.4 (výhrada: VS Code potřebuje delší časový limit spojení, kap. 6.2).

**Necíle (teď ne)**
- Psaní do relace z GUI; ovládání Macu myší a klávesnicí (obrazovka je v první fázi jen sledování).
- Přihlášení heslem; jiný uživatel než ten, pod kterým aplikace běží; profily jiných uživatelů
  (profily podle klíče = možné pozdější rozšíření).
- X11, `ssh -w`, certifikáty OpenSSH. Windows (CMake zůstává multiplatformní, ověřuje se macOS).
- Běh bez GUI (bez aplikace neběží server – neměl by kdo schvalovat).

**Antycíle (selhání, i kdyby to „fungovalo“)**
- Neschválené spojení cokoli způsobí (kanál, tunel, `tcpip-forward`, agent, sftp).
- Po změně sítě platí byť na okamžik stará síť.
- GUI zamrzne kvůli síti nebo protokolu (vlákno GUI nikdy nečeká – pravidlo `ithaca-lib`).
- Výstup aplikace rozbije `scp`/`sftp`/`rsync`.
- Hesla z přepisů skončí na disku nebo v logu, aniž by to uživatel zapnul.
- Kód `apssh` obsahuje síťový stack, SSH protokol nebo volání OS (patří do `ithaca-lib`).

## 3. Omezení

- macOS 26 (Apple Silicon). Vestavěný OpenSSH se nepoužívá a nemění. Žádný root.
- Port pod 1024 jde bez rootu otevřít **jen na všech adresách** (`0.0.0.0`, `[::]`); bind na
  konkrétní adresu vrací EACCES – ověřeno na tomto Macu.
- Repozitář `github.com/alchy/apssh` je **veřejný** – nic tajného do Gitu.
- Pravidla `ithaca-lib` (rozhodnutí uživatele): vše, co sahá na OS, HW, síť a protokol, je
  abstrahované v `ithaca-lib`; porty a adaptéry; nejnižší vrstva v C (C11), výš C++20; cizí kód
  vkládá jen jeho adaptér; chyby hodnotou, bez výjimek; vlákno GUI nikdy nečeká; lint vrstev nad
  `layers.json`; hlavička souboru `@component`, `@purpose`, `@depends`.
- Cizí knihovny pevně v `3rd-party/` (beze změn, build nic nestahuje; skript jen zkontroluje
  upstream a nabídne aktualizaci). Veškeré sestavení odstíní `apssh-run.sh`.
- Logování přes logovací framework `ithaca-lib` (`ithaca::log`).
- Identifikátory anglicky, komentáře v kódu česky bez diakritiky, dokumentace česky s diakritikou.

## 4. Zvažované přístupy

| Přístup | Proč (ne) |
|---|---|
| A) OpenSSH + brána před ním + zapisovač shellu | šifrování nedovolí bráně vidět dovnitř; přepis a tunely jen přibližně; root; `ssh -N` obejde `ForceCommand` |
| B′) vlastní server v Go jako pracovní proces, GUI v C++ | první volba; opuštěno, když uživatel určil, že síť a protokol patří do `ithaca-lib` (C/C++); zbyla by roura s JSON a jejími problémy z review |
| Go jako C knihovna (c-archive) | jeden proces i vyzrálý SSH, ale Go runtime vedle SDL (signály, vlákna) a Go toolchain v knihovně |
| **libssh + mbedTLS jako adaptér portu `ssh` v `ithaca-lib`** | **zvoleno (uživatel, 2026-12-10)** – sedí na pravidla knihovny, jeden proces, žádný další jazyk; mbedTLS pokryje i TLS a CA. Cena: serverové funkce (`-R`, agent, sftp) víc ručně; LGPL u libssh (zdroje veřejné, zachovat možnost přelinkování) |
| SwiftNIO SSH | chybí sftp, nesedí na knihovnu |

## 5. Vrstvy

### 5.1 Tři vrstvy

```
┌──────────────────────────────────────────────────────────────────────────┐
│ apssh (cisty nas kod aplikace – PRINCIP)                                  │
│  schvalovani · kontext uzivatele · profil a opravneni · duveryhodne site │
│  prepisy (co, maskovani, stropy) · obrazovka (kdy) · historie · nastaveni │
│  GUI stranky · stavy ikonky · jedina instance (pravidlo) · logovani       │
├──────────────────────────────────────────────────────────────────────────┤
│ ithaca-lib (nase sdilene – ABSTRAKCE OS, SITE A PROTOKOLU)                │
│  net · ssh · pki · web · term · process+ · screen · desktop · gui+        │
│  + stavajici: log · view · tasks · io · testkit · core                    │
├──────────────────────────────────────────────────────────────────────────┤
│ 3rd-party (cizi, beze zmen, v ithaca-lib/3rd-party)                       │
│  libssh · mbedTLS · libvterm · (stavajici) ImGui · SDL3 · json · doctest  │
├──────────────────────────────────────────────────────────────────────────┤
│ system macOS (jen uvnitr adapteru ithaca-lib)                             │
│  BSD sockety · SystemConfiguration · ScreenCaptureKit · ImageIO · AppKit  │
│  UserNotifications · ServiceManagement · Security · IOKit                 │
└──────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Čistě naše – `apssh`

| Oblast | Obsah |
|---|---|
| Schvalování | stavy žádosti, kód, odpočet, fronta, blokování klíče 15 min, vazba rozhodnutí na id žádosti |
| Kontext uživatele | `j` schvaluje jen `j`; aktivní uživatel konzole (zjišťuje `desktop`) |
| Profil a oprávnění | zaškrtávátka; rozhodnutí povolit/odmítnout pro každý kanál a požadavek (háčky `ssh`) |
| Důvěryhodné sítě | model sítí (aktuální i ručně přidané), co dělat na neznámé síti, port |
| Přepisy | co se zaznamenává, maskování při vypnutém ECHO, stropy, ukládání podle profilu |
| Obrazovka | kdy se smí sledovat, token vázaný na spojení |
| Historie, nastavení | modely, uložení, podpis nastavení (přes `desktop`), reakce na zásah |
| GUI | stránky Spojení, Historie, Profil, Sítě, Nastavení; obsah panelu schválení; stavy ikonky |
| Provoz | jediná instance (pravidlo, zámek dává `desktop`), logování kanály `apssh.*`, `apssh-run.sh` |

`apssh` nemá vlastní `3rd-party/` ani vlastní kód pro macOS; vše jde přes `ithaca-lib`.

### 5.3 `ithaca-lib` – nové komponenty a rozšíření

Vzor port + adaptér (jako `audio_port`/`audio`): čisté C++ hlavičky portu bez třetích stran,
pod nimi adaptér, který jediný vkládá cizí knihovnu nebo systémové API. Agent, který je staví,
nejdřív přečte `docs/architecture.md`, `docs/layers.json`, `docs/guides/` a zapíše komponenty do
`layers.json`.

| Komponenta | Co dá aplikaci | Adaptér |
|---|---|---|
| `net_port` / `net` | rozhraní a adresy IPv4/IPv6, identita sítě (MAC brány), upozornění na změnu sítě, naslouchání (wildcard / konkrétní adresy) a přijetí TCP s místní i vzdálenou adresou, normalizace adres (IPv4-mapped), test „adresa v prefixu“ | BSD sockety, `getifaddrs`, SystemConfiguration, směrovací tabulka |
| `ssh_port` / `ssh` | SSH server **bez vlastní politiky**: klíče hostitele, handshake s termíny a stropy, ověření klíčem (ověřený podpis), pozdržení přihlášení (keyboard-interactive bez otázek s textem), kanály session (pty, shell, exec, env, signály, velikost okna se stropem), `direct-tcpip` (`-L`/`-D`), `tcpip-forward` (`-R`), agent, sftp s událostmi operací, explicitní seznam povolených požadavků, **virtuální cíle** (tunel na jméno jako `apssh` obslouží aplikace v procesu). Každé rozhodnutí (pustit spojení, jméno, klíč, schválení, kanál, požadavek) se ptá aplikace přes háčky a čeká asynchronně – vlákno GUI nikdy. | libssh (server API) nad mbedTLS |
| `pki` | vlastní CA s kritickým omezením jmen a pathlen 0, vydání a obnova listového certifikátu, otisky, export | mbedTLS (X.509) |
| `web` | TLS server nad libovolným proudem (i kanál SSH), malé HTTP, MJPEG (`multipart/x-mixed-replace`), pomůcky `Host`/`Origin`/cookie | mbedTLS (TLS), vlastní HTTP |
| `term` | emulátor terminálu: mřížka, scrollback, klíčové snímky pro přetáčení, pasivní (nic nevrací do pty); widget `TerminalView` ve `view` | libvterm |
| `process` (rozšíření) | spuštění s pty, **zřeknutí odpovědnosti za oprávnění macOS** (relace nedědí oprávnění aplikace), skupiny procesů a jejich ukončení s kontrolou času startu, přihlašovací shell uživatele, potomci bez zděděných fd | `posix_spawn`, `openpty`, `responsibility_spawnattrs_setdisclaim`, `getpwuid` |
| `screen_port` / `screen` | výčet displejů, zmenšené snímky JPEG, stav oprávnění, (volitelně) vyloučení oken vlastní aplikace | ScreenCaptureKit, ImageIO (ObjC++) |
| `desktop` | ikonka v liště (stavy, blikání, menu), nativní plovoucí panel (všechny plochy), oznámení, `requestUserAttention`, spouštění po přihlášení, aktivní uživatel konzole, App Nap a zákaz uspání, klíčenka (podpis nastavení, ACL), ověření podpisu kódu, zámek jediné instance | AppKit, UserNotifications, ServiceManagement, Security, IOKit |
| `gui` (rozšíření) | běh smyčky při skrytém okně, rozsahy písma Mono (rámečky, bloky, braille) | SDL, ObjC++ |

`desktop` nezávisí na `gui` (okno vytahuje aplikace přes zpětná volání).

**Vlákna:** `net` a `ssh` běží jako `tasks::Service` na vlastních vláknech (smyčka událostí
libssh); aplikace dostává snímky stavu s verzí a posílá příkazy (`ithaca-lib` kap. 7.3). Háček
čekající na rozhodnutí uživatele drží jen dané spojení, ne smyčku.

**Logování:** kanály `net.*`, `ssh.*`, `pki.*`, `web.*`, `term.*`, `desktop.*`, `apssh.*`. Do logu
nikdy nejde obsah relací (přepisy, data kanálů), jen metadata (kdo, odkud, jaký kanál, výsledek).

### 5.4 Čistě 3rd-party – `ithaca-lib/3rd-party/`

| Knihovna | Licence | K čemu | Vkládá jen |
|---|---|---|---|
| libssh | LGPL-2.1 | SSH protokol (server) | adaptér `ssh` |
| mbedTLS | Apache-2.0 | kryptografie pro libssh, TLS pro `web`, X.509 pro `pki` | adaptéry `ssh`, `web`, `pki` |
| libvterm | MIT | emulace terminálu | adaptér `term` |
| stávající | – | ImGui, SDL3, nlohmann/json, doctest, písma | jejich adaptéry |

Zápis do `3rd-party/VERSIONS.md` (verze, původ, licence, co je zkopírováno, otisk). Otisky kopií
kontroluje každý build; aktualizaci jen nabízí kontrola upstreamu, provede se na výslovný pokyn.
Bezpečnostní opravy libssh/mbedTLS sleduje `deps` (upozorní na novou verzi s opravou CVE).

## 6. Návrh aplikace

### 6.1 Spuštění aplikace

**První spuštění (průvodce):**
1. V `~/Library/Application Support/apssh/` (0700, soubory 0600) vznikne klíč hostitele ed25519,
   vlastní CA (`pki`, omezení jmen na `apssh`, `localhost`, `127.0.0.1/32`, `::1/128`) a listový
   certifikát (≤ 825 dní, automatická obnova); klíč pro podpis nastavení v klíčence (ACL jen apssh).
2. Import povolených klíčů z `~/.ssh/authorized_keys` (klíče s volbami se neimportují, GUI řekne
   proč) nebo vložení ručně; podporované i FIDO klíče (`sk-ssh-ed25519`).
3. Přehled oprávnění macOS se stavem a tlačítkem do Nastavení systému: Nahrávání obrazovky (jen
   pro sledování obrazovky), Místní síť, Plný přístup k disku (volitelně), Oznámení.
4. Spouštění po přihlášení (výchozí vypnuto).
5. Důvěryhodné sítě: označit aktuální, případně ručně přidat další (kap. 6.3).

**Každé spuštění:**
1. Jediná instance (kap. 6.8). Ikona v Docku, v liště šedé kolečko „spouštím“.
2. Načtení nastavení a ověření jeho podpisu; změna mimo GUI → výstraha se seznamem změn.
3. Aplikace běží pod aktivním uživatelem konzole? Jinak SSH nespustí.
4. Ověření podpisu vlastního balíčku (`desktop`).
5. Start služeb `net` a `ssh`; `ssh` nenaslouchá, dokud aplikace nepředá profil a povolené sítě.
6. `net` ohlásí rozhraní, adresy a identitu sítě.
7. Důvěryhodná síť → naslouchání (kap. 6.3); neznámá → nenaslouchá, okno i menu ukáže „Neznámá
   síť – nenaslouchám [Důvěřovat této síti]“.
8. Obsazený port → GUI to ukáže („Vzdálené přihlášení macOS?“), nic samo nepřepíná.
9. Připraveno: plné kolečko, nahoře adresy a port s příkazy ke zkopírování.
10. Na pozadí: ochrana proti App Nap; při aktivních spojeních zákaz uspání.

**Ukončení:** při běžících spojeních dotaz; pak zavření všech spojení, ukončení procesů relací
(po skupinách) a konec. Spadne-li aplikace, spadne i server (jeden proces): relace s pty
dostanou SIGHUP zavřením pty; relace bez pty ukončí `process` ve své obsluze fatálních signálů
(po skupinách). Co přesto přežije (SIGKILL aplikace), najde a nabídne k ukončení příští start
(seznam skupin uložený v soukromé složce, s kontrolou času startu procesu).

### 6.2 Tok spojení

1. **Přijetí TCP** (`net`). Aplikace spojení pustí jen když (a) místní adresa patří důvěryhodnému
   rozhraní `en*`, (b) zdrojová adresa (po normalizaci) leží v jeho síti/prefixu, (c) seznam má
   aktuální pořadové číslo sítě. Jinak okamžité zavření; v historii sloučený záznam „zahozeno“.
   Strop souběžných neověřených spojení celkem i na IP (`ssh`).
2. **Handshake** s termínem.
3. **Jméno** musí být uživatel aplikace a aktivní uživatel konzole; jinak odmítnuto bez dialogu.
4. **Klíč** z profilu s ověřeným podpisem; jen nabídnutý klíč dialog nespouští; `MaxAuthTries`.
5. **Schválení uvnitř přihlášení – bez výjimky.** Po klíči `ssh` pozdrží přihlášení
   (keyboard-interactive bez otázek) s textem `apssh: Čekám na schválení na Macu… kód 4821`.
   Dokud aplikace neodpoví, spojení není ověřené – protokol sám zakáže kanály i globální
   požadavky. Spike S1 ověří `BatchMode=yes`, git a VS Code; záloha: rozhodnutí po ověření,
   cokoli přijde před ním, spojení zavře.
6. **Panel na Macu** (kap. 6.6): kód, IP a rozhraní/síť, uživatel, otisk a komentář klíče, verze
   klienta (escapovaná), reverzní DNS „neověřeno“, odpočet 60 s. Rozhodnutí vázané na náhodné id.
   Zamítnutí, vypršení, zamčená obrazovka → `Permission denied`.
7. **Přihlášeno.** Ikonka bliká, spojení v seznamu. Další kanály téhož spojení se neschvalují,
   jsou vidět a jdou ukončit; profil se vynucuje u každého kanálu a požadavku.
8. **Změna sítě během relace:** schválená spojení zůstávají, označená „síť už neaktivní“.

VS Code Remote-SSH: doporučit `remote.SSH.connectTimeout` 60+.

### 6.3 Sítě a port

- **Důvěryhodné sítě** (rozhodnutí uživatele): naslouchá se jen na sítích, které uživatel označil.
  Identita = jméno + IPv4 rozsah + IPv6 prefixy + MAC brány. Neznámá síť → nenaslouchá.
- **Ruční přidání sítě, na které Mac ještě nebyl** (požadavek uživatele): v záložce Sítě
  „Přidat síť…“ – jméno, IPv4 rozsah (CIDR), volitelně IPv6 prefixy a MAC/IP brány. Bez MAC brány
  se síť pozná jen podle rozsahu – GUI ji označí „jen podle rozsahu (slabší)“ a při prvním připojení
  k ní nabídne „Připnout bránu“ (uloží MAC). *(Rozhodnutí stavitele.)*
- Počítají se rozhraní `en*`; `utun*`, `awdl`, `llw`, `bridge`, 169.254 ne.
- **IPv6** (rozhodnutí uživatele): jen z prefixů důvěryhodné sítě (ULA, globální /64); `fe80::` ne.
- Localhost výchozí vypnuto; zapnutý = v panelu „místní nebo přeposlané, původ neznámý“.
- **Změna sítě:** `net` ohlásí; aplikace okamžitě odmítá nová spojení, dokud nevyhodnotí novou síť.
- **Port** (rozhodnutí uživatele): výchozí 22, lze změnit na vysoký. Port 22 → naslouchání na všech
  adresách + filtr z kap. 6.2. Vysoký port → naslouchání jen na adresách důvěryhodných rozhraní,
  při změně sítě znovu. Změna portu hned, běžící spojení zůstanou.

### 6.4 Funkce SSH (vynucuje profil)

| Funkce | Poznámka |
|---|---|
| shell s pty | přihlašovací shell uživatele, `TERM`, velikost okna (strop), signály |
| `exec` | přes shell `-c`; tím `scp`, `rsync`, `git` |
| prostředí | `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `SSH_CONNECTION`, `SSH_CLIENT`, `SSH_TTY`; od klienta jen `LANG`, `LC_*` |
| sftp | sftp server z `ssh` s událostmi operací (pro přepis) |
| `-L`, `-D` | `direct-tcpip`; cíl `apssh` = webové rozhraní (kap. 6.7) |
| `-R` | jen 127.0.0.1, porty < 1024 ne, posluchače vidět v GUI |
| `-A` | socket ve složce 0700, smazán po zavření kanálu |
| keepalive, multiplexing | ano |

Relace se spouštějí přes `process` se zřeknutím odpovědnosti (nedědí oprávnění apssh, ani
Nahrávání obrazovky), bez zděděných fd, každá ve vlastní skupině.

### 6.5 Profil uživatele a oprávnění

Rozhodnutí uživatele: profil se zaškrtávátky, výchozí a jediný je účet aplikace (`j` pro `j`).

```
┌ Profil uživatele: j (tento účet) ─────────────────────┐
│  [x] Interaktivní shell                               │
│  [x] Příkazy (ssh mac příkaz, git, rsync)             │
│  [x] Přenos souborů (sftp, scp)                       │
│  [x] Lokální tunely  -L                               │
│  [x] Dynamický tunel -D (SOCKS)                       │
│  [ ] Vzdálené tunely -R                               │
│  [ ] Předání agenta  -A                               │
│  [ ] Sledování obrazovky                              │
│  [ ] Ukládat přepisy relací na disk                   │
│ Povolené klíče       macbook (SHA256:ab…)  [+ přidat] │
│ Čas na schválení     60 s                             │
└───────────────────────────────────────────────────────┘
```

Co profil nepovoluje, `ssh` odmítne jako OpenSSH s vypnutou volbou (`administratively prohibited`).

### 6.6 GUI

```
┌ apssh ───────────────────────────────────────────────────────────────┐
│ ● Naslouchá   síť „Domov“ (en0)                                       │
│   IPv4 192.168.1.133:22  [ssh j@192.168.1.133]                        │
│   IPv6 fd12:3456::1a2b:22 [ssh j@fd12:3456::1a2b]  hostitel SHA256:Xy… │
├─[Spojení]─[Historie]─[Profil]─[Sítě]─[Nastavení]─────────────────────┤
│ ▼ 192.168.1.50  j  „macbook“  12:04      ┃ přepis: shell (120×32)     │
│   ├ shell (pty)              ▶ přepis    ┃ j@mac ~ % ls               │
│   ├ -L 127.0.0.1:5432        ✕           ┃ Desktop Documents …        │
│   └ sftp                     ✕           ┃ j@mac ~ % sudo ls          │
│   [Ukončit spojení]                      ┃ Password: ••••••           │
└──────────────────────────────────────────────────────────────────────┘
```

- **Kde poslouchám** (požadavek uživatele): adresy IPv4/IPv6 a port s příkazy ke zkopírování,
  otisk klíče hostitele a řádek pro `known_hosts`; mění se samo s přepojením sítě.
- **Ikonka v liště** (požadavek uživatele): vždy, i po minimalizaci; kolečko – šedé = nenaslouchá,
  plné = naslouchá, **bliká = někdo je připojený**, výrazný stav = čekající žádost / chyba.
- **Panel schválení** (`desktop`): nativní, nad vším, všechny plochy, zvuk, `requestUserAttention`;
  vždy jedna žádost, další ve frontě; Povolit jen klikem, vstup ~1 s ignorován.

  ```
  ┌ Žádost o připojení ─────────────────────────────┐
  │  kód 4821                                       │
  │  z 192.168.1.50 (en0, „Domov“)                  │
  │  uživatel j · klíč „macbook“ SHA256:ab…         │
  │  klient OpenSSH_10.0 · jans-mbp (neověřeno)     │
  │  [Zamítnout] [Zamítnout a blokovat 15 min] [Povolit] │
  │  zbývá 54 s                                     │
  └─────────────────────────────────────────────────┘
  ```

- **Přepis relace** (požadavek uživatele): rozbalení ukáže celý přepis vstupu i výstupu jako
  skutečnou relaci – výstup přes `term` (`TerminalView`, barvy, celoobrazovkové programy,
  scrollback od začátku); vstup odlišený, jako escapované bajty, **maskovaný při vypnutém ECHO**;
  přetáčení v čase a hledání; strop na relaci se značkou „zkráceno“; relace bez pty jako
  stdin/stdout/stderr; sftp jako seznam operací. Na disk jen se zaškrtávátkem (0600, mimo Time
  Machine, retence).
- **Historie**: zahozená (sloučená), zamítnutá, schválená a ukončená spojení.
- **Sítě**: seznam důvěryhodných sítí, aktuální síť, Přidat síť… (kap. 6.3).
- **Nastavení**: naslouchání, port, localhost, webové rozhraní, displej, klíč hostitele (otisk,
  `known_hosts`, přegenerovat s varováním), certifikát CA (otisk, stáhnout), oprávnění macOS se
  stavem, spouštění po přihlášení.

### 6.7 Webové rozhraní a sledování obrazovky

- **Emulovaný loopback bez bindu** (rozhodnutí uživatele): tunel na virtuální cíl `apssh` obslouží
  aplikace v procesu (`ssh` virtuální cíl → `web` nad kanálem): `ssh -L 8443:apssh:443 mac` →
  `https://localhost:8443`. Žádný port na Macu; skutečné porty localhostu se nezastíní.
- **Přístup** (rozhodnutí uživatele: nic navíc na Macu): schválené spojení + zaškrtávátko v profilu;
  přenáší se celá obrazovka. Proti stránkám v prohlížeči klienta: kontrola `Host`/`Origin` a token
  vázaný na spojení (`ssh mac apssh-view` vypíše URL s tokenem → cookie `HttpOnly; Secure;
  SameSite=Strict`).
- **Snímání:** `screen` v procesu aplikace (oprávnění Nahrávání obrazovky má jen aplikace; relace ho
  nedědí díky zřeknutí odpovědnosti – spike S5, jinak samostatný pomocný proces). Zmenšený JPEG,
  jen když se někdo dívá; do prohlížeče MJPEG.
- **V GUI:** kanál „obrazovka“ u spojení, ukončit; indikátor sdílení v liště i v okně.

### 6.8 Jediná instance

Rozhodnutí uživatele: na Macu nejvýš jedna instance. Stejný uživatel podruhé → vytáhne běžící okno;
jiný uživatel → „apssh už běží pod uživatelem X“. Zámky dává `desktop`; pojistka: port bez
`SO_REUSEPORT`.

### 6.9 Ochrana nastavení

Rozhodnutí uživatele: odhalovat zásahy + dokumentovat. Nastavení podepsané klíčem v klíčence;
změna mimo GUI → výstraha. Ověření podpisu vlastního balíčku. Dokumentace: **schválení = plný
přístup k účtu `j`**; ochrana zásah odhalí, nezastaví.

## 7. Sestavení

```
apssh/
  app/              C++ aplikace (princip + GUI), jen ithaca-lib
  docs/             navrh, prirucka, protokol hacku
  apssh-run.sh      jediny vstup pro sestaveni, testy, spusteni, kontrolu zavislosti
```

- `ithaca-lib` se hledá jako v ostatních projektech (`-DITHACA_LIB_DIR` → `$ITHACA_LIB_DIR` →
  `~/Projects/ithaca-lib` → cache z GitHubu), `ithaca_lib_require(VERSION …)`,
  `ithaca_add_executable(apssh GUI …)`.
- `apssh-run.sh` (bash 3.2): `build` (překlad, složení a podpis `apssh.app`), `test`, `run`,
  `clean`, `deps` (kontrola `3rd-party` proti upstreamu a otiskům, nic nemění), `deps-update`
  (jen na pokyn), `help`; logy v `logs/`, sestavení v `build/`.
- **Podpis** (rozhodnutí uživatele): místní podpisový certifikát v klíčence (jednou potvrdit
  důvěru); spike S3 ověří, že oprávnění přežijí přeložení, jinak Apple Development.

## 8. Testy a ověření

- **ithaca-lib** (testy u komponent, `testkit`): `net` (normalizace, prefixy, výběr rozhraní),
  `ssh` se skutečným `/usr/bin/ssh` na náhodném portu (háčky schválit/zamítnout/vypršet;
  `ssh -N -L`, `-R`, sftp před schválením nic nezpůsobí; shell, exec, `scp`, `sftp`, `rsync`,
  `-L`, `-R`, `-D`, `-A`, `BatchMode=yes`; stropy; virtuální cíl), `pki` (omezení jmen, platnost),
  `web` (`Host`/`Origin`/token), `term` (zlaté snímky obrazovky), `process` (fd v relaci, skupiny,
  zřeknutí odpovědnosti).
- **apssh**: politika nad falešnými službami (schvalování, profil, sítě, maskování ECHO, stropy);
  stránky přes `testkit` (`RecordingUi`); end-to-end se skutečnou knihovnou a `/usr/bin/ssh`.
- **Ruční prohlídka** okna, ikonky, panelu a sledování obrazovky.

### Spiky před stavbou

| Spike | Otázka | Při neúspěchu |
|---|---|---|
| S1 | Keyboard-interactive bez otázek (schválení uvnitř přihlášení) projde u `ssh`, `BatchMode=yes`, git, VS Code – v libssh serveru | záloha z kap. 6.2 bod 5 |
| S2 | Plovoucí panel a ikonka v liště vedle SDL; smyčka při skrytém okně | upravit `desktop` / `gui` |
| S3 | Místní podpisový certifikát: oprávnění přežijí přeložení | Apple Development |
| S4 | libssh + mbedTLS: přeložit z `3rd-party` přes CMake knihovny, server s `direct-tcpip`, `tcpip-forward`, agent, sftp | doplnit ručně / zvážit jiný adaptér |
| S5 | Zřeknutí odpovědnosti – shell z apssh nemá jeho oprávnění | snímání v pomocném procesu |

## 9. Co je na stavitelovi

- Přesný tvar háčků `ssh` (asynchronní rozhodnutí) a C rozhraní spodního patra podle vzoru audio.
- Rozvržení stránek v detailu, pokud drží obsah z kap. 6.6.
- Konkrétní stropy (neověřená spojení, velikost přepisu, termíny).

## 10. Rozhodnutí uživatele (2026-12-10)

- Repozitář `alchy/apssh`; vrstvy: OS/HW/síť/protokol v `ithaca-lib` (rozšiřuje se), aplikace je
  abstrakce a řeší princip; logování přes `ithaca::log`.
- SSH adaptér v `ithaca-lib`: libssh + mbedTLS (C).
- `3rd-party` pevně v Gitu, build nic nestahuje, vše přes `apssh-run.sh`.
- Schválení každého spojení bez výjimky; `j` schvaluje jen `j`; profil se zaškrtávátky.
- Jediná instance; ikona v Docku a v liště (kolečko, bliká při připojení).
- Adresy a port vidět hned; port lze změnit na vysoký.
- Přepis relací vstup i výstup.
- Webové rozhraní jako emulovaný loopback; obrazovka v první fázi jen sledování, bez dalšího
  potvrzení a bez vyříznutí okna apssh.
- Podpis místním certifikátem se zálohou Apple Development; důvěryhodné sítě, lze přidat i síť,
  na které Mac ještě nebyl; odhalování zásahů do nastavení; IPv6 z prefixu důvěryhodné sítě.

## 11. Rozhodnutí stavitele (k připomínkám)

- Ukončení aplikace ukončí všechna spojení (s dotazem).
- Import `authorized_keys`: klíče s volbami se neimportují.
- Výchozí profil: shell, příkazy, sftp, `-L`, `-D` zapnuto; `-R`, `-A`, obrazovka, ukládání
  přepisů vypnuto. Localhost nepovolen.
- Maskování vstupu při vypnutém ECHO; přepisy jen v paměti, pokud profil neřekne jinak.
- Token webového rozhraní přes `ssh mac apssh-view` (ochrana proti stránkám v prohlížeči klienta).
- Ručně přidaná síť bez MAC brány = „jen podle rozsahu“, s nabídkou připnout bránu při prvním
  připojení.
- Výchozí obrazovka: hlavní displej.
