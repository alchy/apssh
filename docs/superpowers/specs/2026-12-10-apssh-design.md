# apssh – SSH mezi vlastními počítači se schválením v GUI (návrh)

**apssh = Autumn Partials SSH** – jméno rodiny: **jedna aplikace `apssh-connect`** na každém počítači
(režim **volající** nebo **přijímající**), prostředník `apssh-relay` (kontejner, implementace
libovolná, návrh Python), protokol obalu **apssh protokol**. Platformy aplikace: **macOS a Windows**.

Stav: návrh v7 k finálnímu schválení, 2026-12-10. v7 = rozhodnutí k otevřeným otázkám (kap. 10):
apssh media potvrzené, jen apssh protokol (bez :22), služba + agent pro zamčenou obrazovku a UAC,
bez push – schválení lokálně nebo přes ATAP (apssh-relay + access-manager, TOTP), web/pki/push z první fáze pryč.
v6 = **transparentní most mezi dvěma systémy**
(obrazovka s ovládáním, schránka, mapování souborů, obousměrně podle lokální politiky, kap. 6.7).
Předchozí: v4 = koncept uživatele se dvěma variantami
spojení mimo LAN (direct device2device a device2relay, kap. 6.10). v5 = **jedna symetrická aplikace
`apssh-connect`** (volající / přijímající) místo dvojice „server pro Mac + klient“, platformy macOS
a Windows, relace v nativním shellu (zsh / PowerShell).
Zapracovaná nezávislá review
(`2026-12-10-apssh-review.md`), rozhodnutí uživatele k nim a přesun sítě a SSH protokolu do
`ithaca-lib` (adaptér libssh + mbedTLS).

## 1. Záměr

Chci se mezi svými počítači (Mac, PC s Windows) dostat přes SSH – z kteréhokoli na kterýkoli –
ale pod vlastní kontrolou. Na každém běží tatáž aplikace `apssh-connect`; relace na Macu končí
v zsh (jako v Terminálu), na PC v PowerShellu. Jde o protokol, ne o shell:

- spojení se přijímá **jen z důvěryhodné lokální sítě**, ke které je přijímající počítač právě
  připojený (mimo LAN kap. 6.10);
- **každé spojení musím nejdřív schválit** v GUI na Macu, bez výjimky;
- přijaté spojení je v GUI **vidět, včetně přepisu terminálu (vstup i výstup)**;
- SSH server umí **běžné věci jako obecně používaný SSH server** (shell, příkazy, tunely,
  sftp/scp, …);
- aplikace je **transparentní most mezi dvěma systémy**: po navázání kanálu jde (obousměrně)
  přenášet obrazovku včetně ovládání myší a klávesnicí, schránku a mapovat souborový systém – co
  z toho smí, určuje **lokální politika** každé strany (kap. 6.7);
- mimo domácí síť **dvě varianty** (kap. 6.10): **direct** – zařízení se připojí na Mac napřímo
  obalené apssh protokolem s klíčem, který si zařízení a Mac předají mezi sebou; **device2relay** –
  přes vlastního prostředníka `apssh-relay`, který obsah nikdy nevidí;
- **celá konfigurace je v GUI**;
- aplikace je **abstrakce nad síťovou vrstvou a protokolem**: v kódu `apssh-connect` je princip
  (schvalování, profil, důvěra, přepisy, GUI), ne IPv4/IPv6 ani SSH; podpora pro síť, protokol
  a OS jde do knihovny [`ithaca-lib`](https://github.com/alchy/ithaca-lib) (naše, rozšiřuje se).

Výsledkem je jedna malá aplikace `apssh-connect` pro macOS (`apssh-connect.app`) a Windows
(`apssh-connect.exe`) a kontejner `apssh-relay` na serveru.

## 2. Cíle, necíle, antycíle

**Cíle**
- Spojení bez platného klíče zařízení (apssh protokol) nebo z rozhraní mimo politiku „odkud
  přijímat“ se zahodí ještě před SSH.
- Žádné spojení se nedostane k shellu, příkazu, souborům, tunelu ani obrazovce, dokud ho uživatel
  neschválí – **lokálně na zařízení**, nebo (jen je-li na zařízení zapnuté) přes **ATAP** na
  `apssh-relay` (kap. 6.10.3). Bez odpovědi do časového limitu se spojení zavře (výchozí = zamítnuto).
- V GUI je seznam živých spojení s kanály (terminál, příkaz, sftp, tunely, obrazovka); každou
  relaci jde rozbalit a vidět přepis. Spojení i kanál jde ukončit.
- Klient (`ssh`, `scp`, `sftp`, `rsync`, `git`, VS Code Remote-SSH) s `ProxyCommand apssh-connect
  call …` nepozná rozdíl proti OpenSSH u funkcí z kap. 6.4 (výhrada: VS Code potřebuje delší
  časový limit spojení, kap. 6.2).

**Necíle (teď ne)**
- **MIDI přes most** – odloženo (rozhodnutí uživatele 2026-12-10). Poznámka pro později:
  `ithaca-lib` má MIDI vstup (RtMidi), výstup ne a Windows WinMM nemá virtuální porty.
- Psaní do textové relace z okna přepisu (přepis je jen ke čtení; ovládání jde přes most).
- **Mikrofon k protějšku** – odloženo (rozhodnutí uživatele): potřebuje virtuální zvukové zařízení
  (ovladač) na druhé straně.
- **Webové rozhraní obrazovky** (prohlížeč přes `ssh -L`, `web`, `pki`, MJPEG) – vypuštěno z první
  fáze (rozhodnutí uživatele); nahrazuje ho nativní most.
- **Push notifikace** (ntfy apod.) – zatím ne (rozhodnutí uživatele); schvalování mimo zařízení
  dělá ATAP (kap. 6.10.3).
- **Obyčejné SSH bez apssh protokolu** (samostatný vstup na portu 22) – zrušeno (rozhodnutí
  uživatele). **SSH zůstává jádrem řešení** (vrstva 3: přihlášení, schválení, shell, sftp, tunely,
  most), jen vždy běží uvnitř apssh protokolu; běžné `ssh` přes `ProxyCommand apssh-connect`.
- Přihlášení heslem; jiný uživatel než ten, pod kterým aplikace běží; profily jiných uživatelů
  (profily podle klíče = možné pozdější rozšíření).
- X11, `ssh -w`, certifikáty OpenSSH. **Linux a Android** – zatím jen macOS a Windows (rozhodnutí
  uživatele); CMake i porty `ithaca-lib` zůstávají multiplatformní.

**Antycíle (selhání, i kdyby to „fungovalo“)**
- Služba mostu (obrazovka, ovládání, zvuk, schránka) běží, aniž by ji lokální politika dané
  strany povolila; mapovaná složka zpřístupní cokoli mimo nabídnuté složky.
- Vzdálené ovládání nejde lokálně okamžitě přerušit; sdílení probíhá bez viditelného indikátoru.
- Neschválené spojení cokoli způsobí (kanál, tunel, `tcpip-forward`, agent, sftp).
- Po změně sítě platí byť na okamžik stará síť.
- GUI zamrzne kvůli síti nebo protokolu (vlákno GUI nikdy nečeká – pravidlo `ithaca-lib`).
- Výstup aplikace rozbije `scp`/`sftp`/`rsync`.
- Hesla z přepisů skončí na disku nebo v logu, aniž by to uživatel zapnul.
- Kód `apssh-connect` obsahuje síťový stack, SSH protokol nebo volání OS (patří do `ithaca-lib`).

## 3. Omezení

- macOS 26 (Apple Silicon) a Windows 11 (x64). Vestavěný OpenSSH (macOS i volitelná součást
  Windows) se nepoužívá a nemění. **Instalace se správcem** (služba, kap. 6.14); síťová část běží
  jako služba s nejmenšími nutnými právy, GUI a relace pod uživatelem.
- Naslouchá se jen na portu apssh protokolu (výchozí 2022, vysoký); Defender Firewall potřebuje
  pravidlo (přidá instalátor).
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
│ apssh-connect (nas kod aplikace – PRINCIP, rezim volajici i prijimajici)  │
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
│ system macOS · Windows (jen uvnitr adapteru ithaca-lib)                   │
│  BSD sockety · SystemConfiguration · ScreenCaptureKit · ImageIO · AppKit  │
│  UserNotifications · ServiceManagement · Security · IOKit                 │
│  Windows: Winsock · IP Helper · ConPTY · Job Objects · Shell_NotifyIcon   │
└──────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Čistě naše – `apssh-connect`

| Oblast | Obsah |
|---|---|
| Schvalování | stavy žádosti, kód, odpočet, fronta, blokování klíče 15 min, vazba rozhodnutí na id žádosti |
| Kontext uživatele | `j` schvaluje jen `j`; aktivní uživatel konzole (zjišťuje `desktop`) |
| Profil a oprávnění | zaškrtávátka; co profil povoluje; předává `ssh` jako **pravidla v datech** (kap. 5.5) |
| Důvěryhodné sítě | model sítí (aktuální i ručně přidané), co dělat na neznámé síti, port |
| Přepisy | co se zaznamenává, maskování při vypnutém ECHO, stropy, ukládání podle profilu |
| Obrazovka | kdy se smí sledovat, token vázaný na spojení |
| Historie, nastavení | modely, uložení, podpis nastavení (přes `desktop`), reakce na zásah |
| GUI | stránky Spojení, Historie, Profil, Sítě, Nastavení; obsah panelu schválení; stavy ikonky |
| Provoz | jediná instance (pravidlo, zámek dává `desktop`), logování kanály `apssh.*`, `apssh-run.sh` |

`apssh-connect` nemá vlastní `3rd-party/` ani vlastní kód pro macOS; vše jde přes `ithaca-lib`.

### 5.3 `ithaca-lib` – nové komponenty a rozšíření

Vzor port + adaptér (jako `audio_port`/`audio`): čisté C++ hlavičky portu bez třetích stran,
pod nimi adaptér, který jediný vkládá cizí knihovnu nebo systémové API. Agent, který je staví,
nejdřív přečte `docs/architecture.md`, `docs/layers.json`, `docs/guides/` a zapíše komponenty do
`layers.json`.

| Komponenta | Co dá aplikaci | Adaptér |
|---|---|---|
| `net_port` / `net` | rozhraní a adresy IPv4/IPv6, identita sítě (MAC brány), upozornění na změnu sítě, naslouchání (wildcard / konkrétní adresy) a přijetí TCP s místní i vzdálenou adresou, normalizace adres (IPv4-mapped), test „adresa v prefixu“ | BSD sockety, `getifaddrs`, SystemConfiguration, směrovací tabulka |
| `ssh_port` / `ssh` | SSH server (přijímající režim) i klient (volající režim, vlastní terminál); server **bez vlastní politiky**: klíče hostitele, handshake s termíny a stropy, ověření klíčem (ověřený podpis), pozdržení přihlášení (keyboard-interactive bez otázek s textem), kanály session (pty, shell, exec, env, signály, velikost okna se stropem), `direct-tcpip` (`-L`/`-D`), `tcpip-forward` (`-R`), agent, sftp s událostmi operací, explicitní seznam povolených požadavků, **virtuální cíle** (tunel na jméno jako `apssh-connect` obslouží aplikace v procesu). Rozhodnutí podle pravidel (povolené sítě, jméno, klíče, typy kanálů a požadavků) dělá `ssh` sám podle **pravidel v datech**, která mu aplikace pošle příkazem; jediné, na co čeká, je **schválení člověkem** – čekající žádost vystaví ve snímku stavu a odpověď dostane příkazem (kap. 5.5). | libssh (server API) nad mbedTLS |
| `pki` *(odloženo s webovým rozhraním)* | vlastní CA s kritickým omezením jmen a pathlen 0, vydání a obnova listového certifikátu, otisky, export | mbedTLS (X.509) |
| `web` *(odloženo s webovým rozhraním)* | TLS server nad libovolným proudem (i kanál SSH), malé HTTP, MJPEG (`multipart/x-mixed-replace`), pomůcky `Host`/`Origin`/cookie | mbedTLS (TLS), vlastní HTTP |
| `term` | emulátor terminálu: mřížka, scrollback, klíčové snímky pro přetáčení, pasivní (nic nevrací do pty); widget `TerminalView` ve `view` | libvterm |
| `process` (rozšíření) | spuštění s pty, **zřeknutí odpovědnosti za oprávnění macOS** (relace nedědí oprávnění aplikace), skupiny procesů a jejich ukončení s kontrolou času startu, přihlašovací shell uživatele, potomci bez zděděných fd | `posix_spawn`, `openpty`, `responsibility_spawnattrs_setdisclaim`, `getpwuid` |
| `screen_port` / `screen` | výčet displejů, zmenšené snímky JPEG, stav oprávnění, (volitelně) vyloučení oken vlastní aplikace | ScreenCaptureKit, ImageIO (ObjC++) |
| `desktop` | ikonka v liště (stavy, blikání, menu), nativní plovoucí panel (všechny plochy), oznámení, `requestUserAttention`, spouštění po přihlášení, aktivní uživatel konzole, App Nap a zákaz uspání, klíčenka (podpis nastavení, ACL), ověření podpisu kódu, zámek jediné instance | AppKit, UserNotifications, ServiceManagement, Security, IOKit |
| `secure` | apssh protokol a obal relay: Noise s předsdíleným klíčem (PSK) a prologem s id, rámce, odvozené podklíče, šifrování malých zpráv | mbedTLS |
| `push` *(zatím ne – bez push)* | port pro push služby | – |
| `tunnel` (nová) | žebříček transportů k relay (WebSocket/TLS, CONNECT přes systémovou proxy s ověřením OS, HTTP/2 a MASQUE, dlouhé dotazování na :80), rámování, keepalive, obnova relace, tolerance inspekce TLS (systémová důvěra, bez pinování) | WinHTTP/SSPI (Windows) · CFNetwork (macOS) pro proxy; TLS přes mbedTLS / systém |
| `bridge` (nová) | multiplex „apssh bridge“ uvnitř SSH subsystému: proudy, priority, řízení toku, obousměrné otevírání, výměna nabídek a politik (kap. 6.7.2) | – (vlastní) |
| `video_port` / `video` (nová) | HW kódování a dekódování H.264/HEVC, adaptivní tok | VideoToolbox · Media Foundation · záloha openh264 |
| `input_port` / `input` (nová) | vkládání myši a klávesnice, převod rozložení, nouzová brzda | CGEvent (macOS) · `SendInput` (Windows) |
| `audio` (rozšíření stávající, miniaudio) | výstup a nahrávání už má; přibude snímání systémového zvuku (loopback), Opus kódování/dekódování, adaptivní buffer, hodiny pro synchronizaci s obrazem | WASAPI loopback přes miniaudio (Windows) · Core Audio process tap / ScreenCaptureKit (macOS) · libopus |
| `clipboard_port` / `clipboard` (nová) | čtení/zápis schránky, sledování změn, citlivé položky | NSPasteboard · Win32 clipboard |
| `clouddrive_port` / `clouddrive` (nová) | cloudový disk: Google Drive API v3 (OAuth PKCE, výpis, čtení po rozsazích, obnovitelné nahrávání, změny, mezipaměť); obecný port pro další úložiště | NSURLSession · WinHTTP; macOS File Provider; Windows přes `fsmount` / Cloud Files |
| `fsmount_port` / `fsmount` (nová) | připojení Google Disku a ithaca-drive do systému (písmeno disku, svazek), obsluha operací; později i složky protějšku | FSKit / WebDAV (macOS) · WinFsp / ProjFS / WebDAV (Windows) |
| `gui` (rozšíření) | běh smyčky při skrytém okně, rozsahy písma Mono (rámečky, bloky, braille) | SDL, ObjC++ |

`desktop` nezávisí na `gui` (okno vytahuje aplikace přes zpětná volání).

**`ithaca-lib` jako overlay nad různými implementacemi HW (rozhodnutí uživatele 2026-12-10).**
Smysl knihovny je být vrstvou nad různými HW a systémovými implementacemi; části komunikace se
proto mohou **přesunout (offload) do HW nebo OS** – hlavně kryptografie a síť – a aplikace ani
protokoly se tím nemění:

| Komponenta | Port | Adaptéry |
|---|---|---|
| `crypto_port` / `crypto` (nová) | AEAD (ChaCha20-Poly1305, AES-GCM), X25519, **ECDH P-256** (klíče v Secure Enclave / TPM), Ed25519, SHA-2, HMAC, HKDF, **AES Key Wrap, AES-SIV, scrypt** (trezor Cryptomator), náhoda | software mbedTLS (výchozí, všude) · macOS CryptoKit / CommonCrypto / Secure Enclave pro klíče · Windows CNG (BCrypt, NCrypt, TPM pro klíče) · CPU instrukce (AES-NI, ARMv8 Crypto) uvnitř mbedTLS |
| `net` | sockety, rozhraní, změny sítě | BSD/Winsock (výchozí) · Network.framework (macOS) · offloady síťové karty (checksum, TSO) jsou volba adaptéru, ne aplikace |

- `secure` (apssh protokol, obal relay) volá **jen `crypto_port`**, ne mbedTLS přímo.
- **SSH uvnitř libssh:** libssh má krypto backend mbedTLS a `3rd-party/` se nemění, takže offload
  jde přes **ovladače PSA Crypto v mbedTLS** (rozhraní pro HW akcelerátory a bezpečná úložiště
  klíčů) – ovladač je náš kód v adaptéru `crypto` a volá stejné systémové API. Klíč hostitele může
  žít v Secure Enclave / TPM (nepřenosný, nejde ukrást kopií souboru).
- Výběr adaptéru za běhu podle dostupnosti (`crypto` hlásí, co je HW a co software); zlaté vektory
  testují všechny adaptéry proti sobě.
- Spike S11: PSA ovladač pro ChaCha20-Poly1305 / AES-GCM a Ed25519 nad CryptoKit a CNG, propustnost
  a latence proti čistému mbedTLS.

**Změny `ithaca-lib` jsou povolené (rozhodnutí uživatele 2026-12-10):** je to naše knihovna –
opravy, rozšíření a nové funkce, které `apssh-connect` potřebuje, jdou **do knihovny**, ne do
obcházek v aplikaci (např. manifest UTF-8 v `ithaca_add_executable` pro Windows, Windows adaptéry,
`crypto`). Platí pravidla knihovny (kap. 5.5) a postup přes koordinátora.

**Windows adaptéry** (stejné porty, druhý adaptér `.cpp` s Win32 vedle macOS `.mm`):

| Komponenta | Windows API |
|---|---|
| `net` | Winsock2, `GetAdaptersAddresses`, `NotifyIpInterfaceChange`, identita sítě (MAC brány přes `GetIpNetTable2`) |
| `process` | ConPTY (`CreatePseudoConsole`), `CreateProcess` bez zděděných handle, Job Objects (skupiny a ukončení), shell = PowerShell (`pwsh`, jinak Windows PowerShell) |
| `screen` | Windows.Graphics.Capture (záloha DXGI Desktop Duplication), WIC JPEG |
| `desktop` | ikona v oznamovací oblasti (`Shell_NotifyIcon`), panel nad vším (topmost), toast, `FlashWindowEx`, spouštění po přihlášení, DPAPI / Credential Manager (podpis nastavení), Authenticode (ověření podpisu), pojmenovaný mutex (jedna instance), `SetThreadExecutionState` |
| `ssh`, `pki`, `web`, `secure`, `term`, `push` | beze změny – libssh, mbedTLS a libvterm jsou multiplatformní; sftp nad cestami Windows |

**Vlákna:** `net`, `ssh` a `screen` běží jako `tasks::Service` na vlastních vláknech (smyčka
událostí libssh). Přechody mezi vlákny jen čtyřmi povolenými cestami `ithaca-lib` (kap. 1.7):
schránka příkazů dovnitř, publikovaný neměnný snímek s verzí ven, bezzámková fronta, výsledky při
`pump()`. Žádná zpětná volání ze služby do aplikace. Čekání na schválení drží jen dané spojení.

**Logování:** kanály `net.*`, `ssh.*`, `pki.*`, `web.*`, `term.*`, `desktop.*`, `apssh.*`. Do logu
nikdy nejde obsah relací (přepisy, data kanálů), jen metadata (kdo, odkud, jaký kanál, výsledek).

### 5.4 Čistě 3rd-party – `ithaca-lib/3rd-party/`

| Knihovna | Licence | K čemu | Vkládá jen |
|---|---|---|---|
| libssh | LGPL-2.1 | SSH protokol (server) | adaptér `ssh` |
| mbedTLS | Apache-2.0 | kryptografie pro libssh, TLS pro `web`, X.509 pro `pki` | adaptéry `ssh`, `web`, `pki` |
| libvterm | MIT | emulace terminálu | adaptér `term` |
| libopus | BSD-3 | kodek zvuku s nízkou latencí a FEC | adaptér `audio` |
| openh264 (záloha) | BSD-2 | softwarový H.264 bez HW kodéru | adaptér `video` |
| WinFsp (kandidát, S12) | GPLv3 + výjimka FLOSS / komerční | disk v uživatelském prostoru na Windows | adaptér `fsmount` |
| stávající | – | ImGui, SDL3, nlohmann/json, doctest, písma | jejich adaptéry |

Zápis do `3rd-party/VERSIONS.md` (verze, původ, licence, co je zkopírováno, otisk). Otisky kopií
kontroluje každý build; aktualizaci jen nabízí kontrola upstreamu, provede se na výslovný pokyn.
Bezpečnostní opravy libssh/mbedTLS sleduje `deps` (upozorní na novou verzi s opravou CVE).

### 5.5 Pravidla `ithaca-lib` pro nové komponenty

Zdroj: `ithaca-lib/docs/architecture.md` (kap. 0.2, 1.1–1.7, 4), `docs/guides/file-header.md`,
`docs/guides/writing-a-page.md`, `docs/guides/cmake-helpers.md`, `CLAUDE.md` knihovny. Platí pro
každou komponentu z kap. 5.3; komponenta bez nich není hotová.

**Soubory a cíle**
- Veřejné hlavičky `include/ithaca/<komponenta>/` (jediná vkládací cesta, `#include <ithaca/…>`),
  implementace `src/<komponenta>/` s vlastním `CMakeLists.txt`, testy `tests/<komponenta>/test_*.cpp`
  (doctest, jeden soubor = jeden test v CTestu), vnitřní hlavičky jen v `src/`.
- **Port + adaptér** (vzor `audio_port`/`audio`): port = cíl `INTERFACE` `ithaca::<x>_port`
  s čistými C++ hlavičkami bez cizího kódu a s falešnou implementací pro testy (`fake_<x>.h`);
  adaptér = cíl `STATIC` `ithaca::<x>`: ploché C rozhraní `hw_<x>.h` (C11, neprůhledný ukazatel,
  prosté struktury, návratové kódy, žádné třídy ani `std::string`), jediný `.c`/`.cpp` (u macOS API
  `.mm`), který vkládá cizí kód, a C++ továrny `<x>_factory.h`, které vracejí port.
- Cizí knihovna: cíl `ithaca::3p_<jméno>` v `cmake/ThirdParty.cmake`, překlad s `-w`, linkuje se
  vždy `PRIVATE`; zápis do `3rd-party/VERSIONS.md` (verze, původ, licence, co je zkopírováno) a do
  seznamu „cizí hlavičku smí vložit jen…“ (test `test_public_headers`). `3rd-party/` se nemění.
- Volba `ITHACA_LIB_WITH_<X>` (výchozí ON) pro komponenty s cizím kódem nebo macOS API (`NET`,
  `SSH`, `TERM`, `SCREEN`, `DESKTOP`); `test_minimal_build` (vše vypnuté) musí dál projít.
  CMake zůstává multiplatformní: na macOS a Windows se překládá adaptér dané platformy, na Linuxu
  zatím jen port (volba vypnutá).
- Knihovna nenastavuje globální volby překladače (`add_compile_options`).

**Vrstvy**
- Každá komponenta zapsaná do `docs/layers.json` (komponenta → povolené závislosti) a řádek
  `"<komponenta>-tests"`; volat jen dolů; `gui` nezná `tasks`/`process`, `desktop` nezná `gui`.
- Navržené závislosti: `net` → core, log, util, tasks; `ssh` → core, log, util, tasks, net,
  process; `pki` → core, log, util, io, crypto; `crypto` → core, log, util; `web` → core, log, util, pki; `term` → core, view;
  `screen` → core, log, util, tasks, io; `desktop` → core, log, util; `process` beze změny vrstvy.
- Kontrola: `python3 tools/codemap.py --root . --lint --layers docs/layers.json` (test `test_layers`)
  = nula chyb; mapa kódu `docs/code-map/` obnovená (`test_docs_codemap`).

**Kód**
- Každý soubor začíná hlavičkou `@component`, `@purpose`, `@depends`, `@thread` (prvních 40 řádků).
- Nad každou veřejnou funkcí komentář: co dělá, z jakého vlákna (`GUI`, `RT-SAFE`, `libovolne`,
  `NE Z GUI VLAKNA`), jak hlásí chybu (`test_docs_comments`).
- C++20, nejnižší vrstva C11. Chyby hodnotou (`Result`), žádné výjimky. Identifikátory anglicky,
  komentáře česky bez diakritiky.
- Vlákna: GUI nikdy nečeká (`Process::wait`, `Job::wait` na GUI zakázané). Mezi vlákny jen
  `tasks::Mailbox` (příkazy), `tasks::Published` (snímek s verzí), bezzámková fronta a výsledky při
  `pump()`; jiný sdílený měnitelný stav je chyba návrhu. **Žádná zpětná volání ze služby do
  aplikace** – proto `ssh` dostává politiku jako data a schválení člověkem jde přes snímek a příkaz.
- Logování `LOG_*` z `ithaca::log` s kanály podle komponenty; nic z obsahu relací.
- **GUI knihovna je `ithaca-lib`** (`view::Ui`, `view::IApp`, `gui::runApp`; rozhodnutí uživatele);
  vzor okna nad fasádou: `ithaca-legacy-wlib/app/gui` (`PlayerWindow` nad `PlayerHooks`, texty přes
  `util::i18n`, test ve skrytém okně) a průvodce `docs/guides/connecting-a-window.md`.
- Stránky GUI aplikace kreslí jen přes `view::Ui` a hook vrstvu (fasádu) aplikace: čtou snímky,
  posílají příkazy, na nic nečekají; chybějící widget (`TerminalView`) se doplní do knihovny,
  stránka ho neobchází.

**Dokumentace (podmínka „hotovo“, ve stejném kroku jako kód)**
- `docs/api/<komponenta>.md` s pevnou osnovou: Účel · Závislosti · Vlákna a real-time · Hlavičky ·
  Klíčové typy · Chyby · Příklad · Hooky (`test_docs_pages`); tabulka Hlavičky odpovídá souborům
  (`test_docs_headers`); příklad je skutečný `tests/docs/example_<komponenta>.cpp` (`test_docs_examples`).
- Formáty na drátě a na disku (např. uložený přepis relace) v `docs/protocols/` s číslem verze
  shodným s konstantou v kódu (`test_docs_protocols`).
- Zápis do rozcestníku `docs/README.md` a tabulky komponent v `docs/architecture.md`; zvýšení verze
  knihovny v `include/ithaca/core/version.h`; apssh-connect pak `ithaca_lib_require(VERSION …)`.

**Postup práce (CLAUDE.md knihovny)**
- Každý agent: jeden ohraničený úkol, vlastní worktree a větev, seznam souborů, které smí měnit,
  kritérium „hotovo, když“, zpráva do `orchestrator_data/handover/<úkol>.md`; průběžné commity,
  nepushuje, nezačleňuje; před stavbou projde sousední projekty.
- Do `main` začleňuje jen koordinátor po vlastním ověření (čistý build, testy, lint, žádná runtime
  data v Gitu); záznam do deníku orchestrátoru, rozhodnutí uživatele do Rozhodnutí.
- Strop 7 ze 14 jader pro všechny procesy dohromady; práce na oknech a GUI levnějšímu modelu.

**Aplikace `apssh-connect` vůči knihovně**
- Vlastní `docs/layers.json` (komponenty `apssh-connect` + povolené komponenty knihovny), hlavičky souborů
  a lint jako v knihovně; `ithaca_check_app_includes(apssh-connect)` (žádné ImGui, SDL, OpenGL ani cizí
  hlavičky v kódu aplikace).
- `cmake/FindIthacaLibDir.cmake` (pořadí `-DITHACA_LIB_DIR` → `$ITHACA_LIB_DIR` →
  `~/Projects/ithaca-lib` → `.ithaca-lib-cache/`); pre-build synchronizaci dělá `apssh-run.sh`
  (lokální složka, jinak klon do `.ithaca-lib-cache/` v `.gitignore`) a zapíše do logu cestu
  a `git rev-parse HEAD` knihovny.

## 6. Návrh aplikace

### 6.1 Spuštění aplikace

**První spuštění (průvodce):**
1. V `~/Library/Application Support/apssh-connect/` (0700, soubory 0600; Windows
   `%APPDATA%\apssh-connect\`, ACL jen uživatel) vznikne klíč hostitele ed25519 (je-li k dispozici,
   v Secure Enclave / TPM přes `crypto`); klíč pro podpis nastavení v klíčence (ACL jen apssh-connect).
2. Import povolených klíčů z `~/.ssh/authorized_keys` (klíče s volbami se neimportují, GUI řekne
   proč) nebo vložení ručně; podporované i FIDO klíče (`sk-ssh-ed25519`).
3. Přehled oprávnění macOS se stavem a tlačítkem do Nastavení systému: Nahrávání obrazovky (most:
   obrazovka), Zpřístupnění (most: ovládání), Souborový systém (Google Disk a ithaca-drive jako svazek), Místní síť, Plný přístup k disku (volitelně), Oznámení.
4. Spouštění po přihlášení (výchozí vypnuto).
5. Důvěryhodné sítě: označit aktuální, případně ručně přidat další (kap. 6.3).

**Každé spuštění:**
1. Jediná instance (kap. 6.8). Ikona v Docku, v liště šedé kolečko „spouštím“.
2. Načtení nastavení a ověření jeho podpisu; změna mimo GUI → výstraha se seznamem změn.
3. Aplikace běží pod aktivním uživatelem konzole? Jinak SSH nespustí.
4. Ověření podpisu vlastního balíčku (`desktop`).
5. Start služeb `net`, `ssh` a `secure`; nic nenaslouchá, dokud aplikace nepředá profil, povolené
   sítě a seznam klíčů zařízení.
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

1. **Přijetí TCP na portu apssh protokolu** (`net`; přímo, nebo předané z řídicího spojení relay).
   U přímého spojení musí rozhraní a zdroj vyhovět politice „odkud přijímat“ (kap. 6.3): u volby
   *důvěryhodné sítě* (a) místní adresa patří důvěryhodnému rozhraní, (b) zdroj (po normalizaci) leží
   v jeho síti/prefixu, (c) seznam má aktuální pořadové číslo sítě. Jinak okamžité zavření; v historii
   sloučený záznam „zahozeno“. Strop souběžných neověřených spojení celkem i na IP.
2. **apssh protokol** (`secure`): prolog s id zařízení, Noise s klíčem zařízení; neznámé nebo
   odvolané id, cizí klíč → zavřít bez odpovědi.
3. **SSH handshake** s termínem (uvnitř apssh protokolu).
4. **Jméno** musí být uživatel aplikace a aktivní uživatel konzole; jinak odmítnuto bez dialogu.
5. **Klíč** z profilu s ověřeným podpisem; jen nabídnutý klíč dialog nespouští; `MaxAuthTries`.
6. **Schválení uvnitř přihlášení – bez výjimky** (lokálně, nebo ATAP, je-li zapnutý). Po klíči `ssh` pozdrží přihlášení
   (keyboard-interactive bez otázek) s textem `apssh: Čekám na schválení na Macu… kód 4821`.
   Dokud aplikace neodpoví, spojení není ověřené – protokol sám zakáže kanály i globální
   požadavky. Spike S1 ověří `BatchMode=yes`, git a VS Code; záloha: rozhodnutí po ověření,
   cokoli přijde před ním, spojení zavře.
7. **Panel na zařízení** (kap. 6.6): kód, IP a rozhraní/síť, uživatel, otisk a komentář klíče, verze
   klienta (escapovaná), reverzní DNS „neověřeno“, odpočet 60 s. Rozhodnutí vázané na náhodné id.
   Zamítnutí nebo vypršení → `Permission denied`. **Zamčená obrazovka nebo nikdo neodpoví do N s:**
   je-li zapnutý ATAP, žádost jde na `apssh-relay` (schválení TOTP přes `access-manager`, kap. 6.10.3,
   limit 5–10 min);
   jinak `Permission denied`.
8. **Přihlášeno.** Ikonka bliká, spojení v seznamu. Další kanály téhož spojení se neschvalují,
   jsou vidět a jdou ukončit; profil se vynucuje u každého kanálu a požadavku.
9. **Změna sítě během relace:** schválená spojení zůstávají, označená „síť už neaktivní“.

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
- **Port apssh protokolu = jediný vstup** (rozhodnutí uživatele: obyčejné SSH na :22 zrušeno):
  výchozí 2022, lze změnit. **Odkud přijímat:** *jen důvěryhodné sítě* (výchozí) / *+ VPN* /
  *všechna rozhraní* (přesměrovaný port). Spojení přes relay přicházejí řídicím spojením a tato
  volba se na ně nevztahuje. Bez přidaného zařízení se nenaslouchá.
- Localhost výchozí vypnuto; zapnutý = v panelu „místní nebo přeposlané, původ neznámý“.
- **Změna sítě:** `net` ohlásí; aplikace okamžitě odmítá nová spojení, dokud nevyhodnotí novou síť.
- Naslouchání podle volby „odkud přijímat“ jen na adresách povolených rozhraní, při změně sítě
  znovu. Změna portu hned, běžící spojení zůstanou.

### 6.4 Funkce SSH (vynucuje profil)

| Funkce | Poznámka |
|---|---|
| shell s pty | přihlašovací shell uživatele (macOS zsh, Windows PowerShell přes ConPTY), `TERM`, velikost okna (strop), signály |
| `exec` | přes shell `-c`; tím `scp`, `rsync`, `git` |
| prostředí | `HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `SSH_CONNECTION`, `SSH_CLIENT`, `SSH_TTY`; od klienta jen `LANG`, `LC_*` |
| sftp | sftp server z `ssh` s událostmi operací (pro přepis) |
| `-L`, `-D` | `direct-tcpip` |
| `-R` | jen 127.0.0.1, porty < 1024 ne, posluchače vidět v GUI |
| `-A` | socket ve složce 0700, smazán po zavření kanálu |
| keepalive, multiplexing | ano |

Relace se spouštějí přes `process` se zřeknutím odpovědnosti (nedědí oprávnění `apssh-connect`,
ani Nahrávání obrazovky), bez zděděných fd, každá ve vlastní skupině. Windows: PowerShell přes
ConPTY v Job Object, bez zděděných handle (zřeknutí odpovědnosti TCC je jen macOS).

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
│  [ ] Most: obrazovka, ovládání, zvuk, schránka (6.7)  │
│  [ ] Ukládat přepisy relací na disk                   │
│ Povolené klíče       macbook (SHA256:ab…)  [+ přidat] │
│ Čas na schválení     60 s                             │
└───────────────────────────────────────────────────────┘
```

Co profil nepovoluje, `ssh` odmítne jako OpenSSH s vypnutou volbou (`administratively prohibited`).

Politika mostu (kap. 6.7) je vázaná na protějšek a nastavuje se lokálně na každé straně:

```
┌ Politika mostu: protějšek „notebook“ ──────────────────────┐
│ Příchozí (co dovolím)           Odchozí (co si beru)        │
│  Obrazovka  [zeptat se]          Obrazovka  [na pokyn]      │
│  Ovládání   [zeptat se]          Schránka   [oba směry]     │
│  Schránka   [zakázat]            Schránka  [oba směry]      │
│  Zvuk       [zeptat se]          Zvuk   [přehrávat]         │
└─────────────────────────────────────────────────────────────┘
```

### 6.6 GUI

```
┌ apssh-connect ───────────────────────────────────────────────────────┐
│ ● Naslouchá   síť „Domov“ (en0)                                       │
│   IPv4 192.168.1.133:2022  [ssh mac]  (ProxyCommand apssh-connect)    │
│   IPv6 fd12:3456::1a2b:2022            hostitel SHA256:Xy…            │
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
- **Zařízení**: klíče zařízení (apssh protokol), přidat / importovat / exportovat / odvolat, cesta
  (direct, relay), poslední použití (kap. 6.11).
- **Relay**: adresa `apssh-relay`, klíč zařízení pro relay (vrstva 1), stav řídicího spojení,
  **Povolit apssh-relay Access Token Approval (ATAP)** – výchozí vypnuto (kap. 6.10.3).
- **Nastavení → Mapování kláves** (placeholder, kap. 6.7.4).
- **Nastavení**: naslouchání, port apssh protokolu a odkud přijímat, localhost, displej, klíč hostitele (otisk,
  `known_hosts`, přegenerovat s varováním), certifikát CA (otisk, stáhnout), oprávnění macOS se
  stavem, spouštění po přihlášení.

### 6.7 Most mezi systémy: obrazovka, vstup, zvuk, schránka

Požadavek uživatele (2026-12-10): **`apssh-connect` je transparentní most mezi dvěma systémy.** Když
je kanál navázaný (SSH uvnitř apssh protokolu, schválené spojení), je **jen na politice**, co jedna
strana vidí a smí na druhé: plnohodnotný přenos obrazovky včetně ovládání myší a klávesnicí,
schránka a mapování souborového systému – a to **oběma směry**. **Politika i mapování se nastavují
lokálně** na každém počítači.

#### 6.7.1 Princip

- **Role „volající / přijímající“ platí jen pro navázání spojení** (kdo koho volá, kdo schvaluje).
  Po navázání je most symetrický: každá strana může nabídnout i použít každou službu.
- **Dvě lokální politiky, obě musí souhlasit:**
  - **co dovolím protějšku** (příchozí): vidět moji obrazovku, ovládat ji, číst/zapisovat moji
    schránku (mapování mých složek – odloženo, kap. 6.7.7);
  - **co si od protějšku beru** (odchozí): zobrazit jeho obrazovku, synchronizovat schránku,
    přehrávat jeho zvuk.
  Služba poběží, jen když ji jedna strana nabízí a druhá ji chce. Protějšek politiku druhé strany
  nemůže změnit, jen vidí výsledek („PC nesdílí obrazovku“).
- **Hodnoty politiky:** *povolit* · *zeptat se* (panel jako u schválení, platí do konce spojení) ·
  *zakázat*. Politika se váže na protějšek (klíč zařízení / klíč SSH), s výchozí politikou pro
  nové protějšky.
- **Výchozí (rozhodnutí stavitele, bezpečné):** příchozí – obrazovka *zeptat se*, ovládání *zeptat
  se*, schránka *zakázat*; odchozí – vše, co protějšek nabídne, jen na pokyn
  uživatele (nic se nemapuje samo). Volající tím, že volá, nic neodkrývá.
- **Viditelnost:** každá aktivní služba je vidět na obou stranách – ikona v liště / oznamovací
  oblasti (sdílím obrazovku, někdo ovládá), jedním klikem jde ukončit.
  Ovládání má „nouzovou brzdu“: klávesová zkratka a pohyb myši na lokální straně ho přeruší.

#### 6.7.2 Kanál mostu

- Uvnitř SSH se most otevírá jako **subsystém `apssh-bridge@autumnpartials.com`** (tak jako sftp).
  Uvnitř běží vlastní **multiplex „apssh bridge“** (rámce s id proudu, prioritou a řízením toku),
  ve kterém **může otevírat proudy kterákoli strana** – tím je most obousměrný, i když SSH kanál
  otevřel volající (libssh obecné kanály ze serveru ke klientovi neumí, subsystém ano).
- Proudy: `control` (nabídky a politika, schvalování „zeptat se“), `screen` (video), `input`,
  `clipboard` (`fs` pro sdílení složek je odložené, kap. 6.7.7). Priorita: input > control > clipboard
  > screen, aby velký přenos souborů nezdržel myš.
- Formát v `docs/protocols/apssh-bridge.md` s číslem verze. Shell, `exec`, tunely a sftp zůstávají
  běžné SSH kanály (kap. 6.4).
- Obraz a vstup s extrémně nízkou latencí jdou **mimo TCP** – samostatný kanál „apssh media“ přes
  UDP (kap. 6.7.3); multiplex v SSH je pro ně jen záloha, když UDP neprojde.

#### 6.7.3 Přenos obrazu s extrémně nízkou latencí – „apssh media“

**Proč ne TCP:** TCP (SSH, WebSocket přes relay) při ztrátě jediného paketu zdrží všechno za ním
(head-of-line blocking) – obraz „zamrzne“ o desítky až stovky ms. Hry a vzdálené plochy s nejnižší
latencí (Parsec, Moonlight/Sunshine, Steam Remote Play) proto posílají video přes **UDP s FEC a bez
opakování**. RDP má také UDP transport.

| Možnost | Latence (LAN, sklo–sklo) | Pro | Proti |
|---|---|---|---|
| Video v SSH/TCP (bridge) | 30–60 ms, při ztrátě skoky | nic navíc | head-of-line blocking |
| WebRTC (RTP/SRTP, ICE) | 40–100 ms | NAT, řízení toku, standard | obří knihovna (libwebrtc), jitter buffer přidává zpoždění, DTLS mimo náš krypto port |
| QUIC datagramy (RFC 9221, Media over QUIC) | ~UDP | standardní řízení toku, migrace spojení, hole punching | knihovny (msquic, ngtcp2) chtějí TLS 1.3 z OpenSSL/quictls/Schannel – mimo mbedTLS a port `crypto` |
| **Vlastní tenký UDP protokol** (jako Parsec, Moonlight) | **15–30 ms** | plná kontrola nad latencí, jen náš port `crypto`, malý | řízení toku a FEC děláme sami |

**Rozhodnutí uživatele 2026-12-10: vlastní tenký protokol „apssh media“ nad UDP.**

- **Klíče a šifrování jako WireGuard:** klíče média se odvodí (HKDF) z handshaku apssh protokolu
  téhož spojení; každý datagram = id kanálu + 64bit čítač (explicitní nonce) + ChaCha20-Poly1305
  (nebo AES-GCM s HW akcelerací přes `crypto`). Okno proti přehrání. Nic nového do `3rd-party`.
- **Navázání:** přes řídicí proud mostu (TCP) si strany vymění UDP adresy a tokeny; direct = UDP na
  port apssh protokolu (2022/UDP); přes relay = `apssh-relay` přeposílá šifrované datagramy
  (UDP port relay, TURN-podobně, obsah nevidí); s hole punchingem (6.10.4) přímo.
- **Video:** rámec rozdělený na pakety pod MTU, **FEC Reed-Solomon** (např. 10–20 % parity podle
  ztrátovosti), **bez opakování**; při ztrátě, kterou FEC nespraví, přijímač požádá o obnovu a
  kodér pošle **intra refresh** (postupné obnovení) místo celého klíčového snímku.
- **Kodér v režimu nejnižší latence:** bez B-snímků, jeden snímek ve frontě, CBR s VBV ≈ 1 snímek,
  řezy (slices) odesílané hned, VideoToolbox `RealTime` + low-latency rate control, Media Foundation
  low-latency; cesta bez kopírování (GPU plocha → kodér). 60 nebo 120 snímků/s.
- **Vstup (myš, klávesy):** malé datagramy s pořadovým číslem a redundancí (každý paket nese i
  poslední 2–3 události) – žádné čekání na opakování; kurzor se kreslí lokálně a pozice se posílá
  zvlášť.
- **Řízení toku:** podle zpoždění (jako GCC/BBR): roste-li zpoždění, sníží se tok kodéru dřív, než
  vzniknou ztráty. Cíl v LAN: od pohybu myši po změnu obrazu **pod 30 ms** při 60 snímcích/s.
- **Záloha:** když UDP neprojde (firewall, relay jen přes WebSocket), jde obraz proudem `screen`
  v mostu přes TCP – funguje, jen s vyšší a kolísavou latencí; GUI to ukáže.
- Formát v `docs/protocols/apssh-media.md`; implementace v komponentě `bridge` (+ `video`, `crypto`).
- Spike S13 změří rozpočet latence (snímání, kódování, síť, dekódování, zobrazení) v LAN a přes
  relay a porovná s QUIC datagramy.

#### 6.7.4 Obrazovka a ovládání

- **Snímání:** `screen` (ScreenCaptureKit / Windows.Graphics.Capture), jen změněné oblasti, kurzor
  zvlášť; výběr displeje a jejich uspořádání.
- **Kódování v HW** (overlay nad HW, kap. 5.3): nová komponenta `video` – H.264 / HEVC přes
  VideoToolbox (macOS) a Media Foundation (Windows), dekódování stejně; softwarová záloha (např.
  openh264, BSD) pro stroje bez HW kodéru. Adaptivní datový tok a snímková frekvence podle linky
  (LAN vs. relay).
- **Vstup:** nová komponenta `input` – vkládání myši (pohyb, tlačítka, kolečko) a klávesnice
  (fyzické kódy kláves + Unicode text, převod rozložení mezi macOS a Windows: Cmd ↔ Ctrl volitelně).
  macOS CGEvent (oprávnění **Zpřístupnění**), Windows `SendInput`.
- **Mapování kláves – sekce v Nastavení (požadavek uživatele: důležité, zatím placeholder).**
  Mezi macOS a Windows se liší modifikátory (Cmd / Ctrl / Win / Option / Alt), rozložení
  (CZ/US, fyzické vs. znakové), zkratky systému (Cmd+Tab, Alt+Tab, Ctrl+Alt+Del, Mission Control)
  a klávesy bez protějšku. Sekce bude mít profily mapování podle protějšku (např. „Mac → PC“),
  tabulku přemapování, volbu „posílat fyzické kódy / znaky“ a co zachytávat. **Obsah a výchozí
  hodnoty se upřesní** (kap. 12); `input` od začátku nese fyzický kód klávesy i znak, aby
  mapování šlo doplnit bez změny protokolu.
- **Prohlížeč na druhé straně:** okno `apssh-connect` s plátnem (`view`), škálování, celá obrazovka,
  přepínání displejů, zachycení klávesových zkratek systému (volitelně).
- **Meze OS:** Windows UIPI – do oken spuštěných jako správce aplikace bez správce neklikne; dialog
  UAC a zamčená obrazovka (zabezpečená plocha) nejdou ovládat bez služby (kap. 12). macOS –
  přihlašovací okno a zamčená obrazovka bez služby/agenta nejdou.

#### 6.7.5 Zvuk

Požadavek uživatele: když jde přenášet zvuk, přenáší se i zvuk. Jde to bez ovladače:

- **Co už `ithaca-lib` má** (`audio_port` / `audio` nad miniaudio; `midi` nad RtMidi):
  výstup (`makeOutput`, prokládané stereo float32) a nahrávání (`makeCapture`, `IAudioCapture`,
  `ICaptureSink` na zvukovém vlákně, RT-SAFE). macOS (Core Audio) ověřený, Windows (WASAPI) obsluhuje
  miniaudio stejným kódem, ale **zatím neověřený** – ověří spike S15.
- **Snímání systémového zvuku** (co počítač právě hraje) = rozšíření `audio`:
  - Windows: **WASAPI loopback** – miniaudio ho umí (`ma_device_type_loopback`), stačí přidat
    volbu do `CaptureSpec` (bez oprávnění navíc);
  - macOS: miniaudio loopback na Core Audio neumí → nový adaptér snímání: **Core Audio process tap**
    (`AudioHardwareCreateProcessTap`, macOS 14.2+, umí vynechat vlastní proces) nebo
    **ScreenCaptureKit** (zvuk systému, macOS 13+, oprávnění Nahrávání obrazovky). Výběr ve S15.
  - Obojí vrací data přes stávající `ICaptureSink`, aplikace se nemění.
- **Kodek Opus** (libopus, BSD-3): rámce 10 ms (volitelně 5 ms), 48 kHz stereo, 64–128 kb/s,
  in-band FEC a DTX (ticho se neposílá). Proud `audio` v „apssh media“ (UDP, kap. 6.7.3) s vyšší
  prioritou než obraz; záloha proudem v mostu přes TCP.
- **Přehrávání** na straně, která se dívá: stávající `audio::makeOutput` z `ithaca-lib`;
  malý vyrovnávací buffer (20–40 ms, adaptivní), synchronizace s obrazem podle časových značek
  (zvuk je hodiny, obraz se k němu přizpůsobí).
- **Politika:** příchozí „zvuk mého počítače smí slyšet protějšek“ (výchozí *zeptat se* spolu
  s obrazovkou), odchozí „přehrávat zvuk protějšku“; volitelně ztlumit zvuk lokálně, když se
  přenáší (aby nehrál na obou místech).
- **Mikrofon opačným směrem** (mluvit do aplikací na druhém počítači) potřebuje na druhé straně
  virtuální zvukové zařízení = ovladač (macOS AudioServerPlugIn, Windows ovladač zvuku) – zatím ne,
  otevřená otázka (kap. 12).
- Spike S15: latence a synchronizace zvuku s obrazem, snímání ScreenCaptureKit vs. WASAPI loopback.

#### 6.7.6 Schránka

- Nová komponenta `clipboard`: text, RTF/HTML, obrázky; soubory ze schránky zatím ne (přišly by
  s odloženým sdílením složek).
- Směr podle politik (jen k protějšku / jen od něj / oba), synchronizace při změně, strop velikosti.
- Hesla ze správců hesel: položky označené jako citlivé (macOS `org.nspasteboard.ConcealedType`,
  Windows `ExcludeClipboardContentFromMonitorProcessing`) se **nepřenášejí**.

#### 6.7.7 Souborový systém – mapování (odloženo)

**Rozhodnutí uživatele 2026-12-10: přímé sdílení složek mezi počítači se pro začátek vypouští.**
Soubory se sdílejí přes **Google Disk** (kap. 6.15) a **ithaca-drive** na relay (kap. 6.16).
Návrh níže zůstává pro pozdější fázi; komponenta `fsmount` se staví i tak – potřebuje ji
připojení Google Disku a ithaca-drive jako jednotky / svazku.


- **Nabídka (příchozí politika):** seznam sdílených složek – cesta, jméno pro protějšek, jen čtení /
  čtení i zápis. Nic mimo nabídnuté složky (kontrola cest proti `..`, symlinkům a junction).
- **Mapování (odchozí, lokálně):** složku protějšku si uživatel připojí – Windows jako **písmeno
  disku** (`Z:`) nebo složku, macOS jako svazek ve Finderu (`/Volumes/<jméno>`). Obousměrně: Mac
  si mapuje složky PC a zároveň PC složky Macu, každý podle svých politik.
- **Protokol:** proud `fs` nese operace (open, read, write, stat, list, rename, delete, lock) –
  sémanticky jako sftp v3 + zámky; obsluhu i klienta dělá `ithaca-lib`.
- **Připojení do systému – nová komponenta `fsmount`** (port + adaptéry), bez vlastního ovladače
  jádra, pokud to jde:
  - macOS: **FSKit** (souborové systémy v uživatelském prostoru, macOS 15.4+), záloha: místní
    WebDAV server v procesu + vestavěný klient Finderu;
  - Windows: **WinFsp** (uživatelský FS jako disk, licence GPLv3 s výjimkou pro FLOSS / komerční –
    ověřit) nebo **ProjFS**; záloha: WebDAV + vestavěný redirektor (`net use Z:`; pozor na strop 50 MB
    na soubor a výkon).
  - Spike S12 vybere adaptéry podle výkonu, licence a chování Finderu/Průzkumníka (náhledy,
    indexace, zamykání Office souborů).
- Odpojení spojení → svazek se odpojí (otevřené soubory dostanou chybu, ne zamrznutí).

#### 6.7.8 Webové rozhraní (dřív 6.7) – vypuštěno z první fáze

Sledování obrazovky v prohlížeči přes `ssh -L 8443:apssh:443` (emulovaný loopback, `web`, `pki`,
MJPEG) **je vypuštěné z první fáze** (rozhodnutí uživatele 2026-12-10); nahrazuje ho nativní most.
Návrh zůstává v historii Gitu (v3–v6), kdyby se vracelo jako pohled bez aplikace.

### 6.8 Jediná instance

Rozhodnutí uživatele: na Macu nejvýš jedna instance. Stejný uživatel podruhé → vytáhne běžící okno;
jiný uživatel → „apssh-connect už běží pod uživatelem X“. Zámky dává `desktop`; pojistka: port bez
`SO_REUSEPORT`.

### 6.9 Ochrana nastavení

Rozhodnutí uživatele: odhalovat zásahy + dokumentovat. Nastavení podepsané klíčem v klíčence;
změna mimo GUI → výstraha. Ověření podpisu vlastního balíčku. Dokumentace: **schválení = plný
přístup k účtu `j`**; ochrana zásah odhalí, nezastaví.

### 6.10 Připojení mimo domácí LAN: dvě varianty

Požadavek uživatele (2026-12-10): relace spouštět z telefonu nebo PC i mimo domácí síť. Koncept
uživatele (diagram `apssh-concept`) má dvě varianty a všechno se jmenuje jednotně **apssh**
(Autumn Partials SSH): aplikace `apssh-connect`, prostředník `apssh-relay`, klient `apssh-connect`,
protokol obalu **apssh protokol**.

| Varianta | Cesta | Vrstvy na drátě | Klíče, které si účastníci předají |
|---|---|---|---|
| **direct (device2device)** | zařízení → Mac přímo (LAN, VPN, přesměrovaný port) | apssh protokol + SSH | jen klíč zařízení (mezi zařízením a Macem) |
| **device2relay** | zařízení → `apssh-relay` ← Mac, oba se připojují ven | obal relay + apssh protokol + SSH (+ TLS na nginx) | klíč zařízení + klíče relay pro zařízení i Mac |

```
direct:       volající ════ apssh protokol (klíč zařízení) ═════════════════════► přijímající
                 └──────── SSH ─────────────────────────────────────────────────────┘

device2relay: volající ══ obal relay ══► apssh-relay ◄══ obal relay ══ přijímající
                 └──────── apssh protokol (klíč zařízení, od konce ke konci) ───────┘
                 └──────── SSH (od konce ke konci) ─────────────────────────────────┘
```

**Jedna aplikace, dva režimy (rozhodnutí uživatele 2026-12-10):** na každém počítači (Mac, PC
s Windows) běží tatáž aplikace `apssh-connect`; je to symetrické. Pro každé spojení má jeden konec
režim:

- **volající** – připojuje se: otevře relaci ve vlastním terminálu, nebo poslouží jako
  `ProxyCommand` běžnému `ssh`, gitu a VS Code (`apssh-connect call domov`);
- **přijímající** – přijímá: SSH server se schválením, přepisem a profilem (kap. 6.1–6.9); relace
  končí v nativním shellu (macOS zsh, Windows PowerShell).

Funkce jsou v obou režimech i na obou platformách stejné – jde o protokol, ne o shell. Jeden počítač
může být současně volající (k jinému) i přijímající. **Ve zbytku textu je „Mac“ v příkladech
přijímající konec a „zařízení“ volající; obojí může být Mac i PC.** Klíč zařízení patří páru
volající ↔ přijímající; párovací tabulka relay páruje účastníky obecně (kdo smí ke komu).
Platformy zatím jen macOS a Windows (rozhodnutí uživatele); Linux a Android později.

**Pojmenování vrstev** (dřív „vrstva 1/2/3“, čísla zůstávají jako zkratka):

- **vrstva 1 – obal relay (device2relay):** kdo smí na `apssh-relay`. Klíč vydává relay.
  Jen ve variantě device2relay.
- **vrstva 2 – apssh protokol (device2device):** obal od konce ke konci mezi zařízením a Macem,
  klíč zařízení vydává apssh-connect (kap. 6.11). V obou variantách stejný – zařízení i Mac mluví stejným
  protokolem, ať je mezi nimi relay, nebo ne.
- **vrstva 3 – SSH** beze změny (klíč hostitele, ověření klíčem, profil, schválení, přepis).

#### 6.10.1 Varianta direct (device2device)

Zařízení a Mac si mezi sebou předají jen **klíč zařízení** (vrstva 2) a spojí se napřímo, bez
vrstvy relay a bez kontejneru (rozhodnutí uživatele 2026-12-10).

- **Kudy:** cokoli, co z zařízení dosáhne na Mac: domácí nebo jiná důvěryhodná LAN, VPN (`utun*`,
  např. WireGuard/Tailscale), přesměrovaný port na domácím routeru.
- **Port apssh protokolu:** apssh-connect naslouchá na **samostatném portu** (výchozí 2022, vysoký, bez
  rootu, bind na konkrétní adresy) – od v7 jediný vstup (obyčejné SSH na :22 zrušeno). Na drátě
  není SSH banner, takže skener
  na tomto portu nepozná SSH; bez platného klíče zařízení spojení skončí po první zprávě
  handshaku. *(Rozhodnutí stavitele: samostatný port místo rozpoznávání protokolu podle prvních
  bajtů na :22 – jednodušší filtr a nezávislé vypnutí obyčejného SSH.)*
- **Odkud přijímat** (Nastavení, port apssh protokolu): *jen důvěryhodné sítě* (výchozí) /
  *důvěryhodné sítě + VPN rozhraní* / *všechna rozhraní* (pro přesměrovaný port). Protože vstup
  ověřuje klíč zařízení ještě před SSH, je širší příjem bezpečný víc než u :22; GUI u volby
  „všechna rozhraní“ ukáže varování, že port je vidět z internetu.
- **Výběr klíče:** spojení začíná otevřeným prologem `apssh/1` + **id zařízení** (Noise prolog,
  vázaný do handshaku). Podle id apssh-connect vybere PSK; neznámé nebo odvolané id → zavřít bez odpovědi.
  Stejný prolog platí i uvnitř varianty device2relay.
- **Schválení:** podle cesty. Spojení z důvěryhodné LAN → panel na Macu; z VPN nebo přesměrovaného
  portu → také panel na zařízení; když je zamčeno nebo nikdo neodpoví, ATAP (kap. 6.10.3), je-li
  zapnutý.
- **Klient:** `apssh-connect` jako `ProxyCommand`: `apssh-connect add domov --direct mac.local:2022`.
  Volitelně `--direct … --relay …` = nejdřív zkusit přímo (krátký časový limit), pak přes relay.

#### 6.10.2 Varianta device2relay

Mac je za NATem, cesta vede přes server uživatele (`mail.autumnpartials.com`); Mac i zařízení se
připojují **ven** na server, server jen spojuje: `Mac → apssh-relay ← telefon | PC`.

**Princip (rozhodnutí uživatele): `apssh-relay` nikdy nevidí obsah komunikace, je jen proxy.**
Relay **vydává vlastní symetrické klíče** (vrstva 1), které slouží jen pro komunikaci s relay.

- **Vrstva 1 – obal relay:** relay vydá klíč pro Mac a pro každé zařízení (export do souboru,
  předání na uživateli, mimo síť). Obal Noise s předsdíleným klíčem mezi účastníkem a relay. Relay
  podle něj ověří, kdo se připojuje, a podle párovací tabulky (které zařízení smí ke kterému
  Macu) spojí proudy. Cizí bez klíče se k relay vůbec nedostane. Klíč jde v relay odvolat.
- **Vrstva 2 – apssh protokol:** stejný jako u varianty direct. Relay ho nezná, takže vrstvu 1
  rozbalí a pod ní vidí jen šifrovaný proud.
- **`apssh-relay` = vlastní program** (místo OpenSSH): přijímá spojení přes nginx (kap. 6.13),
  drží řídicí spojení s Macem; když se přihlásí zařízení, oznámí to Macu řídicím spojením, Mac
  otevře nové odchozí spojení se značkou relace a relay oba proudy spojí (bez vlastního
  multiplexu). Nemá žádné klíče vrstvy 2 ani 3. Správa klíčů relay (vydat, exportovat, odvolat,
  párování) přes jeho vlastní příkazovou řádku v kontejneru.
- **Přijímající `apssh-connect`** drží řídicí spojení s relay a obnovuje ho; každé spárované spojení předá
  serverové části jako nové spojení. Pro apssh-connect je relay další typ sítě („Odkudkoli“).
- **Co relay vidí:** metadata (kdo podle klíče vrstvy 1, id zařízení z prologu vrstvy 2, kdy, jak
  dlouho, objem, IP), nic z obsahu. Napadený relay nemůže číst ani se vydávat za Mac (nemá klíč
  vrstvy 2), může jen spojení zablokovat.
- **Kontejner se staví podle pravidel hostitele** `CONTAINER-RULEZ` (kap. 6.13): `apssh-relay` je
  malý program s libovolnou implementací (rozhodnutí uživatele; návrh Python, základ obrazu
  `python:3.12-slim`, IMG-1) v repozitáři `apssh`, složka `relay/`. Protokol obalu je standardní
  Noise, takže relay a `apssh-connect` (C++, mbedTLS) spolu mluví bez sdíleného kódu;
  `ithaca-lib` se na Linuxu stavět nemusí.

#### 6.10.3 Schválení: lokálně, nebo ATAP přes `apssh-relay` a `access-manager`

Rozhodnutí uživatele 2026-12-10 (místo push notifikací); identitu ověřuje
[`access-manager`](https://github.com/alchy/access-manager) (naše komponenta, kterou `apssh-relay`
používá).

- **Výchozí: jen lokálně.** Spojení schválí uživatel panelem přímo na přijímajícím zařízení.
  Když tam nikdo není (zamčená obrazovka, cesty), spojení se nenaváže.
- **ATAP – apssh-relay Access Token Approval** (volba na zařízení *„Povolit apssh-relay Access
  Token Approval“*, **výchozí vypnuto**): když je obrazovka zamčená nebo nikdo neodpoví panelu do
  N s (výchozí 30 s), žádost jde na `apssh-relay`. Schválí ji uživatel na schvalovací stránce
  relay **TOTP kódem z autentikátoru v telefonu**, který ověří `access-manager`. Bez zapnutého
  ATAP se zařízení připojí **jen po lokálním schválení**.
- **`access-manager`** (autentikátor a adresář skupin, TOTP, realmy podle FQDN): vrací **verdikt,
  ne session** (`authenticate(user, {"totp": kód}, purpose="atap")` → `ok` + skupiny); relay je
  v něm zaregistrovaná **aplikace s klíčem aplikace** (`Access.remote`, realm např.
  `relay.autumnpartials.com`). Autorizaci (kdo smí schvalovat které zařízení) rozhoduje relay sám
  podle párovací tabulky a skupin z verdiktu – `access-manager` ACL nedrží (jeho zásada).
- **Registrace:** uživatel se zaregistruje v `access-manager` (spárování TOTP přes QR, párovací
  token platí do prvního přihlášení) a na stránkách `apssh-relay` (přihlášení TOTP) zaregistruje
  každé zařízení; zařízení dostane klíče pro relay (vrstva 1), které si importuje (kroky b, c, e).
  Klíč zařízení pro apssh protokol (vrstva 2) **dál nikdy přes relay nejde**.
- **Cesta žádosti:** přijímající zařízení drží s relay trvalé řídicí spojení (vrstva 1) a žádost
  i odpověď jdou jím **okamžitě**; dotazování v pravidelných intervalech jen jako záloha, když
  řídicí spojení není. Relay dál nevidí provoz – ten jde jiným kanálem (apssh protokol).
- **Upozornění e-mailem (volitelné):** relay může poslat e-mail „žádost o připojení čeká“ s odkazem
  na schvalovací stránku. **Odkaz sám nic neschválí** – stránka ukáže kód žádosti (např. 4821,
  stejný vidí volající v terminálu), zařízení, IP a čas a schválí až **TOTP kód + Povolit** (POST).
  Automatické otevření odkazu poštovním skenerem je tím neškodné.
- **Limit pro ATAP:** 5–10 min; volající zatím čeká v přihlášení.
- **Bezpečnost (uvedeno poctivě):** relay může spojení zablokovat; schválit ho může jen s platným
  TOTP od uživatele, a ani pak se sám dovnitř nedostane – nemá klíč zařízení (vrstva 2) ani SSH
  klíč. ATAP chrání proti ukradenému zařízení (zloděj má klíče, nemá telefon s TOTP). Zbývající
  riziko: napadený relay **a** `access-manager` spolu s ukradeným zařízením; proto ATAP jen opt-in
  a **fáze 2**: schválení podepsané klíčem uživatele (passkey / WebAuthn), které přijímající
  zařízení ověří samo.
- **Provoz:** `access-manager` běží jako samostatný kontejner (rootless podman, systemd, porty jen na
  127.0.0.1 za nginx – sedí na `CONTAINER-RULEZ`), REST API 22000, konzole správy 22001.

#### 6.10.4 Pozdější rozšíření: hole punching (direct přes NAT)

Varianta direct dnes potřebuje, aby zařízení na Mac dosáhlo (LAN, VPN, přesměrovaný port). Hole
punching by umožnil direct i tehdy, když jsou **oba konce za NATem**: `apssh-relay` jen
zprostředkuje adresy (řídicím spojením, které Mac už drží), pak se oba konce pokusí naráz poslat
pakety na veřejnou adresu toho druhého a NATy je pustí jako odpověď.

- **Spolehlivost:** závisí na typu NAT, ne na protokolu. Domácí routery s mapováním nezávislým
  na cíli (endpoint-independent) projdou většinou; **symetrický NAT** (mapování podle cíle, časté
  u CGNAT mobilních operátorů a firemních sítí) prostý hole punching rozbije – je-li symetrický
  na obou stranách, prakticky nefunguje. Měření Ford a kol. (USENIX 2005): UDP prošlo u ~82 %
  NAT, TCP jen u ~64 %. Proto ho každé řešení (Tailscale/DERP, WebRTC/TURN) používá **jen jako
  pokus s pádem na relay** – u nás na device2relay.
- **IPv6** NAT nemá, ale stavové firewally ano; souběžné otevření spojení tam obvykle projde,
  takže je-li IPv6 na obou koncích, je šance vysoká.
- **Cena:** spolehlivý hole punching je přes UDP, takže pod apssh protokol patří spolehlivý
  proudový transport nad UDP (QUIC – další cizí knihovna v `ithaca-lib` a v Pythonu), udržování
  mapování NAT (keepalive po desítkách sekund), výměna kandidátů adres přes relay (relay vidí
  IP adresy, ty ale vidí už dnes).
- **Bezpečnost se nemění:** obsah dál chrání apssh protokol (klíč zařízení) a SSH; relay se
  dozví jen adresy a že se pokus konal.
- **Návrh:** samostatná etapa po M3 (`apssh-connect --direct auto`: pokus o hole punching s krátkým
  limitem, jinak device2relay). Nejdřív spike S8 (úspěšnost z mobilní sítě a z cizí Wi-Fi na
  domácí Mac, IPv4 i IPv6).

#### 6.10.5 Průchod omezenými sítěmi: obě nohy přes 443 (a 80)

Požadavek uživatele (2026-12-10), upřesněný: spojení přes `apssh-relay` musí projít **všude** –
firemní síť, hotel, letiště, mobilní síť s omezeními, HTTP proxy. Proto **obě nohy** (volající →
relay a přijímající → relay) jdou ven jako běžný webový provoz na **TCP 443**, jako nouzová cesta
**TCP 80**; obsah je vždy uvnitř apssh protokolu (vrstva 2) a obalu relay (vrstva 1), takže ani
proxy s inspekcí TLS nevidí nic než šifru.

**Žebříček transportů** – `apssh-connect` zkouší souběžně (jako „happy eyeballs“), drží první
funkční a na pozadí zkouší lepší; GUI ukazuje, kudy spojení jde:

| # | Cesta | Pro co | Projde |
|---|---|---|---|
| 1 | direct: TCP + UDP :2022 (LAN, VPN, přesměrovaný port; později hole punching) | vše, media přes UDP | jen když je přijímající dosažitelný |
| 2 | relay: **WebSocket přes TLS :443** („speciální GET“ = `GET` s `Upgrade: websocket`) + **UDP** pro apssh media | relace i media | běžné sítě |
| 3 | relay: jen **TCP :443** – media jako rámce ve WebSocketu (záloha z kap. 6.7.3) | vše, vyšší latence | sítě, které blokují UDP |
| 4 | relay přes **HTTP proxy**: `CONNECT relay:443` (systémové nastavení proxy, PAC/WPAD; ověření proxy přes OS – Windows WinHTTP/SSPI s NTLM/Kerberos, macOS CFNetwork) a uvnitř cesta 2/3 | vše | firemní sítě s povinnou proxy |
| 5 | relay přes HTTP/2 nebo HTTP/3: **tunel v protokolu** – WebSocket přes HTTP/2 (rozšířený `CONNECT`, RFC 8441), UDP přes HTTP (MASQUE `CONNECT-UDP`, RFC 9298) pro media | vše, media i přes 443 | sítě/proxy, které pouštějí jen HTTP/2 nebo HTTP/3; podpora v nginx a knihovnách – spike S17 |
| 6 | relay na **TCP :80**: WebSocket bez TLS, nebo **dlouhé dotazování** (streamovaný `GET` dolů, `POST` po kouscích nahoru), když průhledná proxy WebSocket rozbije | vše, nejpomalejší | téměř všude; obsah je dál šifrovaný Noise, chybí jen TLS obal |

- **Dešifrování TLS po cestě je v pořádku (požadavek uživatele).** Vnější TLS je jen dopravní
  obal; důvěra stojí na vnitřním protokolu (obal relay = Noise s klíčem relay, apssh protokol =
  Noise s klíčem zařízení, SSH s klíčem hostitele). Proxy s inspekcí TLS (firemní MITM s vlastní
  kořenovou CA) proto obsah nevidí a nic nezfalšuje – nejvýš spojení zablokuje. Důsledky:
  - vnější TLS se ověřuje proti **systémovému úložišti důvěry** (tam firemní CA bývá), **žádné
    pinování** certifikátu relay na vnější vrstvě; když ověření selže, `apssh-connect` nabídne
    pokračovat („vnější TLS neověřené – vnitřní protokol ověřený, otisk relay sedí“) a zapíše to
    do historie; relay stejně ověří klíč vrstvy 1 a zařízení apssh protokol;
  - proxy smí měnit hlavičky, bufferovat odpovědi, přerušit dlouhé spojení nebo omezit velikost
    rámce → malé rámce, keepalive, rychlé znovupřipojení a **obnovení relace** (token relace ve
    vnitřním protokolu; relace na přijímajícím běží dál, volající se vrátí do stejné relace);
  - inspekce vidí jen metadata: jméno relay (SNI/Host), velikosti a časy.
- **Kde to žije:** žebříček transportů, rámování, obnova relace a obal relay jsou **protokol
  `ithaca-lib`** – nová komponenta `tunnel` (port + adaptéry: WebSocket přes TLS, CONNECT přes
  systémovou proxy, HTTP/2 / MASQUE, dlouhé dotazování) nad `net`, `crypto` a `secure`;
  `apssh-connect` ji používá v obou režimech. Formát v `docs/protocols/apssh-tunnel.md` s číslem
  verze; `apssh-relay` (libovolná implementace) se proti němu testuje zlatými vektory.
- **Relay strana:** nginx na 443 (TLS, HTTP/1.1 + HTTP/2, později HTTP/3 kvůli MASQUE) a 80;
  WebSocket i dlouhé dotazování vedou do `apssh-relay`. UDP port pro media je navíc, ne podmínka.
- **Přijímající** drží řídicí spojení stejným žebříčkem – za restriktivní sítí také jen přes 443.
- **Vzhled provozu:** standardní TLS 1.3 a HTTP; bez maskování a domain frontingu (nesnažíme se
  obcházet zákazy, jen projít běžnými omezeními portů a proxy).
- **Výkon:** cesty 3–6 nesou media přes TCP → latence obrazu stoupá (head-of-line blocking); GUI
  ukáže „omezená síť – obraz přes TCP“.
- Spike S17: průchod firemní proxy (CONNECT s ověřením NTLM/Kerberos), proxy s inspekcí TLS,
  WebSocket přes HTTP/2 a MASQUE v nginx, dlouhé dotazování na :80, měření latence každé cesty.

### 6.11 Klíče zařízení (apssh protokol, vrstva 2)

Preference uživatele (2026-12-10): symetrické klíče, které obalí komunikaci mezi zdrojem
(zařízení) a cílem (Mac); zařízení a Mac si je **předají mezi sebou**, nikdo třetí je nevidí.

- **Vznik klíče – oba směry:** v GUI „Zařízení → Přidat zařízení“ vytvoří apssh-connect pro zařízení
  256bitový klíč (PSK) a id a **exportuje** ho (krok a). Nebo opačně: `apssh-connect keygen`
  vytvoří klíč na zařízení a apssh-connect ho **importuje** (krok a′). Výsledek je stejný: týž klíč na obou
  koncích, porovnatelný otiskem.
- **Export do souboru** (např. na USB disk), volitelně zašifrovaného heslem; pro pohodlí i QR kód
  na obrazovce. Seznam zařízení, cesty, které zařízení používá (direct / relay), poslední použití,
  **odvolání** jedním klikem (klíč přestane platit okamžitě).
- **Předání klíče je na uživateli** (rozhodnutí uživatele 2026-12-10), vždy **mimo síť a mimo
  relay**: např. USB. apssh-connect klíč nikdy neposílá sítí ani přes relay. `apssh-connect` klíč
  načte ze souboru (`apssh-connect import <soubor>`), uloží ho s právy 0600 a soubor na USB nabídne
  smazat.
- **Protokol:** Noise s předsdíleným klíčem `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, prolog
  `apssh/1` + id zařízení (kap. 6.10.1): PSK slouží jako vzájemné ověření, efemérní výměna klíčů
  dává forward secrecy. Uvnitř obalu běží nezměněné SSH. Bez PSK se nedá navázat ani vydávat za
  Mac. Rámce: délka + šifrovaný blok (Noise transport, max. 65535 B). Popis v
  `docs/protocols/apssh-protocol.md` s číslem verze.
- **Odvozené podklíče** (HKDF) z jednoho PSK: obal tunelu, klíče apssh media, párování podpisového
  klíče zařízení.
- **Volající režim a běžné SSH klienty:** `ssh`, git ani VS Code obal neumí, proto
  `apssh-connect call <profil>` slouží jako `ProxyCommand`
  (`ssh -o ProxyCommand="apssh-connect call domov" j@mac`) – obslouží vrstvu 2 vždy a vrstvu 1
  u cesty přes relay. Nebo `apssh-connect` otevře relaci ve vlastním terminálu (`term`, klient
  `ssh`). Jedna implementace v C++ nad `ithaca-lib` (`secure`) na macOS i Windows; `apssh-relay` má
  vlastní implementaci a interop hlídají zlaté vektory a spike S6. *(Mění rozhodnutí stavitele
  v4: `apssh-connect` už není Python, je to celá aplikace.)*
- **Kde to žije:** na Macu je mechanismus obalu (Noise nad mbedTLS: X25519, ChaCha20-Poly1305,
  SHA-256, HKDF) nová komponenta `ithaca-lib` `secure`; kdo má jaký klíč, export, import, odvolání
  a QR je princip v `apssh-connect`. Relay: libovolná implementace Noise (návrh Python `noiseprotocol` nad `cryptography`).

### 6.12 Klíče – kdo co exportuje a importuje

Postup uživatele (2026-12-10), doplněný o krok na zařízení a o variantu direct:

| Krok | Kdo | Klíč | Varianta |
|---|---|---|---|
| a | **přijímající** – export | klíč zařízení (vrstva 2) | direct i device2relay |
| a′ | **přijímající** – import (místo a) | klíč vytvořený `apssh-connect keygen` na volajícím | direct i device2relay |
| b | **relay** – export | klíč pro zařízení (vrstva 1) a klíč pro Mac (vrstva 1) | jen device2relay |
| c | **přijímající** – import | klíč přijímajícího pro relay (vrstva 1, z kroku b) | jen device2relay |
| d | **relay** – import (volitelné, místo b) | klíč vrstvy 1 vytvořený jinde, např. v apssh-connect | jen device2relay |
| e | **volající** – import | klíč zařízení (z a); u relay navíc klíč vrstvy 1 (z b) | direct: jen a · relay: a + b |

- **Direct = jen a (nebo a′) a e.** Zařízení a Mac si vymění jediný klíč a víc nic.
- Relay své klíče vrstvy 1 vydává sám (b), takže krok **d** je jen druhá cesta pro toho, kdo
  chce klíč vrstvy 1 vytvořit jinde; relay pak klíč nevydává, ale přijme.
- **Klíč vrstvy 2 relay nikdy nedostane** – ani importem; `apssh-relay import` přijímá jen
  soubor typu `relay-access` (typ je v hlavičce souboru a relay jiný odmítne).
- Každý soubor s klíčem nese typ (`device-e2e` / `relay-access`), id účastníka a otisk; obě strany
  ukazují otisk, aby šlo porovnat, že na obou koncích je týž klíč. Předání souborů je na uživateli
  (např. USB), nikdy přes síť.

### 6.13 Kontejner `apssh-relay` podle `CONTAINER-RULEZ`

Pravidla hostitele: `/www/soc/repo/CONTAINER-RULEZ.md` na `mail.autumnpartials.com` (jiný projekt
uživatele – jen číst, citovat ID). Služba `<s>` = `apssh-relay`.

| Oblast | Jak je splněna |
|---|---|
| Obraz (IMG-1…6) | `FROM python:3.12-slim`, uživatel uid 1000, strhnout suid/sgid, `HEALTHCHECK` na `/healthz`, naslouchá na `0.0.0.0` uvnitř; v obraze jen kód, žádné klíče ani konfigurace |
| Build (BLD-1…4) | `relay/deploy/container-build-apssh-relay.sh` jako účet služby, `--format docker`, jedno spuštění pod `--userns keep-id:uid=1000,gid=1000` |
| Běh (RUN-1…10) | vše v `/usr/local/bin/apssh-relay-container` (`container-run-apssh-relay.sh`), `--help`, default → env → flag, fail-fast před `rm -f`, publikace jen `127.0.0.1:<port>`, `--init --rm --stop-timeout 15`, `--cap-drop ALL`, `no-new-privileges`, `--read-only` + `/tmp` tmpfs `noexec`, datový mount `nosuid,nodev,noexec` |
| Síť (NET-1, 2) | pasta s publikací na 127.0.0.1 (TCP) a **UDP port pro apssh media** (přeposílání šifrovaných datagramů); kvůli ATAP relay **odesílá e-mail přes SMTP hostitele** → `map-host-loopback` jen na port SMTP, zdůvodnění v komentáři wrapperu (k ověření proti NET-2) |
| Proxy (PXY-1…8) | veřejný vstup jen přes hostitelský nginx: **TLS na nginx**, uvnitř WebSocket na `127.0.0.1`; v proudu WebSocketu je obal vrstvy 1, takže nginx po sundání TLS vidí jen šifru. `X-Real-IP $remote_addr`, bezpečnostní hlavičky v server bloku, `limit_req` na navázání spojení (PXY-8), WebSocket upgrade a dlouhé `proxy_read_timeout` |
| Logy (LOG-1, 2) | `k8s-file` do `$HOME/logs/apssh-relay.log`; logují se jen metadata (id účastníka, čas, délka, objem), nikdy obsah |
| systemd (SVC-1…8) | `apssh-relay-container.service` podle skeletu (0644, bez `NoNewPrivileges`, `RestrictSUIDSGID`, `Delegate`, `cgroupfs`, `SuccessExitStatus=143`) |
| Tajemství (CFG-1…4) | klíče vrstvy 1, klíč aplikace pro `access-manager`, registrace zařízení a párovací tabulka v datovém mountu `0600` (CFG-2 b), přihlašovací údaje SMTP jako tajemství podmana, nikdy v env, obraze ani gitu; fail-fast na chybějící úložiště klíčů |
| Hostitel (HST-1…6) | `container-install-apssh-relay.sh`: vlastní účet `apssh-relay` (`nologin`, bez sudoers), vlastní nepřekrývající se subuid/subgid, linger; vhost nginx s certifikátem |
| SELinux (SEL) | datový mount jen tohoto kontejneru → `:Z` |
| IPC, SEG | N/A (žádný socket se sousedy, žádné vzorky) |

- **Správa klíčů v kontejneru** (vydat, export, import, odvolat, párování):
  `podman exec apssh-relay apssh-relay keys …` jako účet služby; export se zapíše do datového
  mountu, odkud ho uživatel zkopíruje.
- **Otevřené (jako PXY-3 u workbench):** uvnitř pasta kontejneru vypadá každý místní peer jako
  veřejná adresa hostitele; relay proto bere IP z `X-Real-IP` a slouží jen pro metadata
  a omezování, ne k rozhodování o přístupu (to dělá klíč vrstvy 1).
- **Kroky vlastníka** (zápisy do `/etc`, `systemctl`, DNS, certifikát): připravíme skripty, uživatel
  je spustí sám.
- **Webové stránky relay** (registrace zařízení, stažení klíčů vrstvy 1, schvalovací stránka ATAP)
  běží ve stejném kontejneru za nginx; přihlášení a schválení TOTP přes `access-manager` (relay je
  jeho aplikace s klíčem aplikace v tajemství podmana), CSRF, omezování pokusů. Správa z příkazové řádky (`apssh-relay keys …`) zůstává pro správce.

### 6.14 Služba a agent: zamčená obrazovka, UAC, okna správce

Rozhodnutí uživatele 2026-12-10: **služba hned** – most má ovládat i zamčenou / přihlašovací
obrazovku, dialogy UAC a okna spuštěná jako správce. To jeden proces v relaci uživatele neumí,
proto se `apssh-connect` dělí na tři části s oddělenými právy:

| Část | Běží jako | Dělá | Nedělá |
|---|---|---|---|
| **služba** `apssh-connect-svc` | Windows služba (LocalSystem, později virtuální účet, kde to jde) · macOS LaunchDaemon (root) | naslouchání a apssh protokol, spojení s relay, spouštění agentů do správné relace / plochy, předání spojení agentovi | GUI, politika uživatele, obsah relací (jen přeposílá) |
| **agent v relaci** | uživatel (Windows `CreateProcessAsUser` do aktivní relace; macOS LaunchAgent) | GUI, schvalovací panel, politika, SSH server, shell, most (obrazovka, vstup, schránka, složky, zvuk) | nic s právy správce |
| **agent zabezpečené plochy** | Windows: SYSTEM na ploše Winlogon (UAC, zamčená obrazovka) · macOS: LaunchAgent s `LimitLoadToSessionType = LoginWindow` | jen snímání obrazovky a vkládání vstupu, když je zamčeno nebo běží UAC | shell, soubory, schránka, politika |

- **Kdo schvaluje, když je zamčeno:** u zamčené obrazovky nemá panel kdo odkliknout → **ATAP**
  (kap. 6.10.3), pokud je zapnutý; jinak se spojení nenaváže. Odemčení počítače dělá uživatel
  přes most sám (zadá heslo na zamykací obrazovce) – apssh-connect hesla nezná a neukládá.
- **Komunikace služba ↔ agent:** místní socket / pojmenovaná roura s kontrolou identity druhé
  strany (PID, uživatel, podpis kódu); služba nepřijímá od agenta nic kromě definovaných zpráv.
- **Dopad napadení (poctivě):** služba běží s nejvyššími právy – chyba v ní (hlavně v apssh
  protokolu a příjmu spojení, které služba zpracovává) = celý počítač. Proto: služba je co
  nejmenší, parsování SSH a mostu dělá až agent uživatele, služba po přijetí jen ověří apssh
  protokol a předá proud; fuzzing apssh protokolu je podmínka vydání.
- **Instalace:** se správcem (instalátor MSI / pkg), služba a agenti podepsaní; odinstalace
  vše odstraní. Jediná instance platí pro agenta v relaci (kap. 6.8).
- **Windows UIPI:** agent v relaci do oken správce neklikne → když je popředí okno správce,
  vstup převezme agent zabezpečené plochy / pomocník se zvýšenými právy (spike S16).
- Spike S16: snímání a vstup na ploše Winlogon a v UAC, macOS přihlašovací okno (ScreenCaptureKit
  a CGEvent v LoginWindow kontextu), předávání spojení služba → agent.

### 6.15 Google Disk sdílený mezi registrovanými počítači

Požadavek uživatele (2026-12-10): součástí aplikace je možnost připojit **Google Disk** a sdílet
ho mezi registrovanými počítači – na Macu jako **svazek** ve Finderu, na PC jako **jednotku**
(písmeno disku). Rozhodnutí uživatele: **každý počítač se ke Googlu připojuje přímo**.

- **Princip:** každý počítač mluví s Google Drive API (v3) sám – data tečou přímo Google ↔
  počítač, ne přes relay ani přes most. **Sdílí se jen nastavení** (účet Google, vybrané složky /
  sdílené disky, jméno svazku a písmeno jednotky, velikost mezipaměti, složky „vždy offline“):
  uloží se k registraci uživatele na `apssh-relay` (šifrované klíčem uživatele, relay ho nečte)
  a nový registrovaný počítač ho převezme – zbývá jen přihlásit se ke Googlu.
- **Přihlášení ke Googlu (OAuth 2.0 pro desktopové aplikace, RFC 8252):** systémový prohlížeč,
  PKCE, přesměrování na loopback. Proběhne **na každém počítači zvlášť**; obnovovací token
  **nikdy neopustí zařízení** (klíčenka / DPAPI přes `crypto`, je-li k dispozici, zabalený
  klíčem v Secure Enclave / TPM). Relay tokeny ani data nikdy nemá. Odpojení v Nastavení token
  smaže a odvolá u Googlu.
- **Připojení do systému:**
  - macOS: **File Provider** (rámec Apple pro cloudové disky – Finder ukazuje stav souborů,
    stahování na vyžádání, odstranění z mezipaměti); svazek v postranním panelu Finderu;
  - Windows: **jednotka `G:`** (volitelné písmeno) – virtuální disk přes adaptér `fsmount`
    (výběr ze S12: WinFsp / ProjFS) s vlastní mezipamětí, nebo Cloud Files API (zástupné soubory
    jako OneDrive) ve složce + písmeno jednotky namapované na tu složku. Vybere spike S18.
- **Nová komponenta `ithaca-lib` – `clouddrive`** (port + adaptér Google Drive): výpis, čtení po
  rozsazích, nahrávání (obnovitelné), přejmenování, koš, změny přes `changes.list` (dotazování
  každých 30–60 s; push kanály Googlu by chtěly veřejný HTTPS koncový bod), mezipaměť na disku
  s limitem; HTTPS přes systémový klient (NSURLSession / WinHTTP – overlay nad OS) nebo `tunnel`.
  Port je obecný, aby šlo později přidat OneDrive / Dropbox.
- **Sémantika Google Disku, kterou je potřeba přeložit:** dvě položky stejného jména v jedné složce
  (přípona „(2)“), dokumenty Google (Dokumenty, Tabulky…) nejsou soubory → zástupce `.gdoc` /
  `.gsheet`, který otevře prohlížeč (volitelně export do Office / PDF jen pro čtení); sdílené disky;
  zkratky (shortcuts); koš místo smazání; Google nemá zámky souborů → při souběžné změně se uloží
  obě verze („… (konflikt z PC)“).
- **Offline:** stahování na vyžádání, složky „vždy offline“, nahrávání ve frontě, když není síť;
  stav (synchronizováno / čeká / chyba) ve Finderu, Průzkumníku i v okně aplikace.
- **Google a oprávnění aplikace (ověřit, S18):** rozsah `drive` (celý disk) je u Googlu
  „omezený“ (restricted) – veřejná aplikace by potřebovala ověření Googlem a bezpečnostní
  posouzení. Pro vlastní použití stačí **vlastní projekt Google Cloud** ve stavu *In production*
  (neověřená aplikace: varovná obrazovka při přihlášení, limit 100 uživatelů). Ve stavu *Testing*
  obnovovací tokeny **po 7 dnech vyprší** – nepoužívat. ID klienta desktopové aplikace není
  tajemství; uloží se do sdíleného nastavení.
- **Politika:** Google Disk je služba každého počítače zvlášť, ne služba mostu; na každém počítači
  jde vypnout nebo omezit na vybrané složky.
- **Šifrování dat na Google Disku (požadavek uživatele, rozhodnutí 2026-12-10):** data se na Disk
  ukládají **zašifrovaná na straně počítače**, Google vidí jen šifru.
  - **Formát kompatibilní s Cryptomatorem** (vault format 8): obsah AES-256-GCM po kouscích 32 KiB,
    jména AES-SIV, `vault.cryptomator` podepsaný HMAC-SHA256, `masterkey.cryptomator` (klíče
    obalené AES Key Wrap). Otevřený a auditovaný formát; data jdou otevřít i aplikacemi Cryptomator
    (např. telefon) jako záchranná cesta nezávislá na `apssh-connect`.
  - **Jeden hlavní klíč uživatele** (256 b) pro trezor, **obalený pro každý registrovaný počítač**:
    každý počítač má vlastní pár klíčů **P-256** v Secure Enclave / TPM (ty X25519 neumí); hlavní klíč
    se obalí ECDH (P-256) + HKDF + AES-256-GCM pro veřejný klíč počítače. Obalené kopie leží u
    registrace na `apssh-relay` – relay je nerozbalí.
  - **Rozlišení klíčů:** čip (Secure Enclave / TPM) nikdy neopustí **soukromý klíč počítače**, ne
    hlavní klíč. Každý počítač si ze **své** obalené kopie rozbalí (uvnitř čipu) **týž** hlavní klíč
    do paměti a dešifruje jím data; hlavní klíč existuje v čitelné podobě jen v paměti počítače,
    který ho právě používá, a po síti jde jen obalený.
  - **Nový počítač:** po registraci ho uživatel potvrdí na počítači, který klíč už má (porovná
    otisk veřejného klíče nového počítače); ten hlavní klíč obalí pro nový počítač. Odebrání
    počítače = smazání jeho obalené kopie (pro jistotu nabídnout rotaci hlavního klíče).
  - **Obnova: vytištěný obnovovací klíč** při založení trezoru (formát obnovovacího klíče
    Cryptomatoru – slova), jinak nic. Bez něj ztráta všech počítačů = ztráta dat (uvést v GUI).
  - **Žádná nová knihovna** – vše přes `crypto` (mbedTLS, offload CryptoKit / CNG): AES-GCM,
    HMAC-SHA256 a AES Key Wrap už jsou; **doplní se** AES-SIV (složené z AES-CMAC a AES-CTR, které
    mbedTLS má), scrypt (jen kvůli heslu v `masterkey.cryptomator` pro aplikace Cryptomator)
    a ECDH P-256 v portu (mbedTLS, CryptoKit i CNG ho mají).
  - **Daň:** Google na zašifrovaných souborech neumí náhled, hledání ani Dokumenty Google; sdílení
    s jinými uživateli Googlu nejde (nemají klíč). Šifrovat celý připojený disk, nebo jen složku
    trezoru – volba (výchozí: trezor jako vybraná složka).
- Spike S18: OAuth a stav projektu Google (In production, limit tokenů), File Provider na macOS,
  jednotka G: na Windows (WinFsp / ProjFS / Cloud Files + písmeno), výkon a chování dokumentů
  Google, konflikty.

### 6.16 ithaca-drive – úložiště na relay

Požadavek uživatele (2026-12-10): kromě Google Disku bude **ithaca-drive** – soubory se ukládají
na vlastní server (`apssh-relay`) a připojí se stejně jako Google Disk: **svazek** na Macu,
**jednotka** na PC.

- **Stejné šifrování jako Google Disk:** trezor ve formátu Cryptomator se **stejným hlavním klíčem
  uživatele** obaleným pro každý počítač (kap. 6.15). Server ukládá jen šifru, jména souborů
  taky šifrovaná – zásada „relay nevidí obsah“ platí i pro úložiště. Trezor jde mezi Google
  Diskem a ithaca-drive přesunout beze změny.
- **Stejná komponenta:** `clouddrive` dostane druhý adaptér `ithaca-drive` (vedle Google); mezipaměť,
  offline, fronta nahrávání, připojení přes File Provider / `fsmount` jsou společné.
- **Server:** samostatný kontejner `ithaca-drive` vedle `apssh-relay` podle `CONTAINER-RULEZ`
  (vlastní účet, datový mount, kvóta na uživatele); je to „hloupé“ úložiště bloků šifrovaných
  souborů. Přístup přes nginx :443 a žebříček transportů (`tunnel`, kap. 6.10.5) – projde tam,
  kudy projde relay.
- **Ověření:** počítač se prokáže klíčem pro relay (vrstva 1) a registrací; uživatel = identita
  z `access-manager`. Server zná jen, komu patří které šifrované bloky a kolik místa zabírají.
- **Protokol:** malé REST API (výpis adresáře, čtení po rozsazích, obnovitelné nahrávání,
  přejmenování, koš, změny od značky), popsané v `docs/protocols/ithaca-drive.md` s číslem verze;
  implementace klienta v `ithaca-lib` (`clouddrive`), serveru libovolná (návrh Python).
  Alternativa ke zvážení: WebDAV (hotové servery i klienti) – rozhodne spike S19.
- **Verze a koš:** server drží koš a N posledních verzí souboru (šifrovaných), kvóta je počítá.
- **Zálohy:** záloha datového mountu serveru je bezpečná i mimo server – obsahuje jen šifru;
  obnova dat vyžaduje hlavní klíč (počítač nebo vytištěný obnovovací klíč).
- **Synchronizace mezi počítači:** změny přes „změny od značky“ (dotazování), nebo upozornění
  řídicím spojením relay, které už počítač drží – rychlejší než u Google Disku.
- Spike S19: vlastní REST vs. WebDAV, výkon přes 443 a přes proxy, kvóty, chování svazku
  a jednotky (stejné jako u Google Disku).

## 7. Sestavení

```
apssh/
  app/              C++ aplikace apssh-connect (princip + GUI, oba rezimy), jen ithaca-lib
  relay/            apssh-relay (kontejner, navrh Python) a nasazeni
  docs/             navrh, prirucka, protokol hacku
  apssh-run.sh      jediny vstup pro sestaveni, testy, spusteni, kontrolu zavislosti
```

- `ithaca-lib` se hledá jako v ostatních projektech (`-DITHACA_LIB_DIR` → `$ITHACA_LIB_DIR` →
  `~/Projects/ithaca-lib` → cache z GitHubu), `ithaca_lib_require(VERSION …)`,
  `ithaca_add_executable(apssh-connect GUI …)`.
- `apssh-run.sh` (bash 3.2): `build` (překlad, složení a podpis `apssh-connect.app`), `test`, `run`,
  `clean`, `deps` (kontrola `3rd-party` proti upstreamu a otiskům, nic nemění), `deps-update`
  (jen na pokyn), `help`; logy v `logs/`, sestavení v `build/`.
- **Windows:** `apssh-run.ps1` se stejnými příkazy (vzor: wrappery `ithaca-legacy-wlib` se
  společnou logikou `tools/run-common.ps1`) (MSVC + Ninja, podpis Authenticode,
  `apssh-connect.exe` a instalátor s pravidlem firewallu).
- **Podpis** (rozhodnutí uživatele): místní podpisový certifikát v klíčence (jednou potvrdit
  důvěru); spike S3 ověří, že oprávnění přežijí přeložení, jinak Apple Development.

## 8. Testy a ověření

- **ithaca-lib** (testy u komponent, `testkit`): `net` (normalizace, prefixy, výběr rozhraní),
  `ssh` se skutečným `/usr/bin/ssh` na náhodném portu (příkazy schválit/zamítnout, vypršení;
  `ssh -N -L`, `-R`, sftp před schválením nic nezpůsobí; shell, exec, `scp`, `sftp`, `rsync`,
  `-L`, `-R`, `-D`, `-A`, `BatchMode=yes`; stropy; virtuální cíl),   `secure` (zlaté vektory Noise PSK s prologem, interop s Pythonem `apssh_wire`, odmítnutí
  neznámého id a cizího PSK), `term` (zlaté snímky obrazovky), `process` (fd v relaci, skupiny,
  zřeknutí odpovědnosti).
- **apssh**: politika nad falešnými službami (schvalování, profil, sítě, maskování ECHO, stropy);
  stránky přes `testkit` (`RecordingUi`); end-to-end se skutečnou knihovnou a `/usr/bin/ssh`:
  doma (port 2022), **direct** (`ssh -o ProxyCommand="apssh-connect …"` na port apssh protokolu)
  a **device2relay** (relay v kontejneru na localhostu).
- **relay a `apssh-connect`** (pytest): `apssh_wire`, párování, odvolání, typy souborů s klíči,
  relay nikdy nepřijme klíč typu `device-e2e`.
- **Ruční prohlídka** okna, ikonky, panelu a sledování obrazovky.

### Spiky před stavbou

| Spike | Otázka | Při neúspěchu |
|---|---|---|
| S1 | Keyboard-interactive bez otázek (schválení uvnitř přihlášení) projde u `ssh`, `BatchMode=yes`, git, VS Code – v libssh serveru | záloha z kap. 6.2 bod 5 |
| S2 | Plovoucí panel a ikonka v liště vedle SDL; smyčka při skrytém okně | upravit `desktop` / `gui` |
| S3 | Místní podpisový certifikát: oprávnění přežijí přeložení | Apple Development |
| S4 | libssh + mbedTLS: přeložit z `3rd-party` přes CMake knihovny, server s `direct-tcpip`, `tcpip-forward`, agent, sftp | doplnit ručně / zvážit jiný adaptér |
| S5 | Zřeknutí odpovědnosti – shell z apssh-connect nemá jeho oprávnění | snímání v pomocném procesu |
| S6 | apssh protokol: C (mbedTLS, `secure`) ↔ Python (`noiseprotocol`) si rozumí včetně prologu | opravit podle zlatých vektorů |
| S7 | WebSocket přes nginx: dlouhé spojení, keepalive, `limit_req` | upravit nastavení nginx |
| S11 | Offload krypta: PSA ovladač mbedTLS nad CryptoKit a CNG, klíč hostitele v Secure Enclave / TPM | zůstat u softwarového mbedTLS |
| S19 | ithaca-drive: vlastní REST vs. WebDAV, výkon přes 443 a proxy, kvóty, verze, chování svazku a jednotky | WebDAV se stávajícím serverem |
| S18 | Google Disk: OAuth a stav projektu (In production, platnost tokenů), File Provider na macOS, jednotka G: na Windows, dokumenty Google, konflikty, výkon | jen jednotka přes fsmount s vlastní mezipamětí |
| S17 | Průchod sítěmi: CONNECT přes firemní proxy s NTLM/Kerberos, proxy s inspekcí TLS, WebSocket přes HTTP/2 (RFC 8441), MASQUE CONNECT-UDP, dlouhé dotazování na :80, latence každé cesty | zůstat u WebSocketu přes 443 a CONNECT |
| S16 | Služba a agenti: snímání a vstup na ploše Winlogon / v UAC, macOS přihlašovací okno, předání spojení služba → agent | bez zamčené obrazovky, jen UAC v odemčené relaci |
| S15 | Zvuk: snímání systémového zvuku (ScreenCaptureKit, WASAPI loopback), Opus 10 ms, synchronizace s obrazem, celková latence | vyšší buffer / jen bez synchronizace |
| S12 | Mapování složek: FSKit vs. WebDAV (macOS), WinFsp vs. ProjFS vs. WebDAV (Windows) – výkon, licence, Finder/Průzkumník, zámky Office | WebDAV na obou |
| S13 | Obrazovka přes most: HW kódování, latence LAN vs. relay, vstup myši pod 50 ms v LAN | snížit rozlišení / snímky, později QUIC |
| S14 | Vkládání vstupu: oprávnění Zpřístupnění (macOS), UIPI a zabezpečená plocha (Windows), převod rozložení kláves | omezit na neadministrátorská okna |
| S9 | Windows: libssh + mbedTLS server s PowerShell relací přes ConPTY, sftp nad cestami Windows | doplnit adaptér / ruční obsluha kanálu |
| S10 | Windows: okno `ithaca-lib` (`gui`/`view`) na Windows, manifest UTF-8 v `ithaca_add_executable` (zatím chybí), panel nad vším z aplikace na pozadí, ikona v oznamovací oblasti vedle SDL, podpis a SmartScreen | toast s akcí místo panelu |
| S8 | (později) Hole punching z mobilní sítě a cizí Wi-Fi na domácí Mac, IPv4 i IPv6 | zůstat u device2relay |

## 9. Co je na stavitelovi

- Přesný tvar pravidel v datech, snímků a příkazů `ssh` a C rozhraní spodního patra podle vzoru audio.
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

- Připojení odkudkoli přes vlastního prostředníka (`Mac → server ← zařízení`), služby v kontejneru
  nesmí vidět obsah; schválení push notifikací – fáze 1 kód v terminálu, fáze 2 šifrovaná
  a podepsaná schválení (v7: místo push ATAP přes relay a access-manager, TOTP); export symetrických klíčů zařízení, které obalí spojení.
- Jednotné jméno **apssh** (Autumn Partials SSH): `apssh-relay` (ne router ani gateway – „brána“
  už znamená výchozí bránu sítě v identitě důvěryhodné sítě), `apssh-connect`, apssh protokol.
- **Jedna aplikace `apssh-connect`**, režim volající / přijímající, symetrické; relace v nativním
  shellu (macOS zsh, Windows PowerShell) – jde o protokol, ne o shell.
- **Platformy zatím jen macOS a Windows.**
- `ithaca-lib` je naše: změny, opravy a nové funkce jsou povolené; je to overlay nad HW, takže
  kryptografie a síť se mohou přesunout do HW / OS (port `crypto`, adaptéry `net`).
- Grafika: `ithaca-lib` (`view`, `gui`).
- **Transparentní most mezi dvěma systémy:** po navázání kanálu obrazovka s ovládáním myší
  a klávesnicí, schránka a mapování souborového systému, obousměrně; co smí, rozhoduje jen
  politika, nastavovaná lokálně na každé straně (mění necíl „obrazovka jen sledování“).
- `apssh-relay` = kontejner s libovolnou implementací (návrh Python).
- Dvě varianty mimo LAN: **direct (device2device)** – zařízení a Mac si mezi sebou předají jen
  klíč zařízení, vrstva relay se nepoužije; **device2relay** – navíc klíče relay (vrstva 1).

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
- Most jako SSH subsystém `apssh-bridge@autumnpartials.com` s vlastním multiplexem (obousměrné
  proudy bez obecných kanálů ze serveru v libssh); hodnoty politiky povolit / zeptat se / zakázat;
  bezpečné výchozí (obrazovka a ovládání *zeptat se*, schránka vypnuto); nouzová brzda.
- Webové rozhraní (dřív 6.7) je mimo etapy M1–M3, dokud se nerozhodne (kap. 12).
- MIDI přes most zatím odloženo.
- **v7 – rozhodnutí k otevřeným otázkám (2026-12-10):**
  - přenos obrazu, zvuku a vstupu: vlastní UDP **apssh media** (potvrzeno);
  - webové rozhraní obrazovky (`web`, `pki`, MJPEG) vypuštěno z první fáze;
  - **služba hned** – služba + agenti pro zamčenou obrazovku, UAC a okna správce (kap. 6.14);
  - mapování složek na Windows vybere spike S12;
  - **obyčejné SSH na :22 zrušeno** – jediný vstup je apssh protokol; SSH zůstává jádrem uvnitř;
  - **bez push** – schválení lokálně na zařízení, nebo **ATAP** (apssh-relay Access Token Approval:
    registrace uživatele a zařízení, schválení TOTP ověřeným v `access-manager`, e-mail jen jako
    upozornění); volba na zařízení,
    výchozí vypnuto (kap. 6.10.3);
  - hole punching po M3 spolu s apssh media;
  - mikrofon k protějšku odložen.
  - **Google Disk** (požadavek uživatele): připojení jako svazek (Mac) / jednotka (PC), sdílené
    nastavení mezi registrovanými počítači, **každý počítač se ke Googlu připojuje přímo**, token
    nikdy neopustí zařízení (kap. 6.15);
  - **přímé sdílení složek mezi počítači odloženo** – soubory přes Google Disk a **ithaca-drive**
    (úložiště na relay, stejné šifrování, kap. 6.16);
  - **data na Google Disku šifrovaná** ve formátu Cryptomator, jeden hlavní klíč obalený pro
    každý počítač (P-256 v Secure Enclave / TPM), vytištěný obnovovací klíč, bez nové knihovny.
  - **průchod omezenými sítěmi**: obě nohy k relay přes 443 (nouzově 80) – WebSocket, CONNECT
    přes HTTP proxy, tunel v HTTP/2 a HTTP/3, dlouhé dotazování (kap. 6.10.5).
- Zvuk se přenáší s obrazem (rozhodnutí uživatele): systémový zvuk bez ovladače, Opus v apssh
  media, politika jako u obrazovky; mikrofon opačně zatím ne.
- Obraz a vstup s nízkou latencí: vlastní UDP protokol „apssh media“ (WireGuard-style šifrování
  klíči z apssh protokolu, FEC, bez opakování, intra refresh), TCP jako záloha (kap. 6.7.3).
- Varianta direct na **samostatném portu** (výchozí 2022) místo rozpoznávání protokolu na :22;
  příjem výchozí jen z důvěryhodných sítí.
- Prolog apssh protokolu nese id zařízení v otevřené podobě (Mac podle něj vybere PSK); relay
  ho vidí jako metadata.
- Klíč zařízení jde vytvořit na obou stranách (export z přijímajícího, nebo `apssh-connect keygen`
  na volajícím a import na přijímajícím).
- `apssh-connect` umí `--direct` a `--relay` současně: nejdřív přímo, pak přes relay.

## 12. Otevřené otázky

- **Linux a Android** později: porty `ithaca-lib` jsou připravené, chybí adaptéry.
- **Mapování kláves** (placeholder v Nastavení): výchozí profily Mac ↔ PC, co se zachytává,
  fyzické kódy vs. znaky, české rozložení.
- **ATAP fáze 2:** čím podepsat schválení, aby ho relay nezfalšoval (passkey / WebAuthn na
  telefonu, podpisový klíč uživatele registrovaný na přijímajícím zařízení).
- **Relay a NET-2 v `CONTAINER-RULEZ`:** relay volá `access-manager` (127.0.0.1 za proxy), volitelně
  odesílá upozornění e-mailem přes SMTP hostitele
  a kvůli apssh media potřebuje UDP port – ověřit proti pravidlům hostitele.

- **Google Disk – čí projekt Google Cloud:** vlastní projekt uživatele (In production, neověřený,
  varovná obrazovka) vs. ověřená aplikace (posouzení Googlem). Návrh: vlastní projekt.

Rozhodnuté otázky z v6 jsou v kap. 10 (v7).
