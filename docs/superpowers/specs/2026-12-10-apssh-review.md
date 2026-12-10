# apssh – nezávislé review návrhu (2026-12-10)

Dvě nezávislá review návrhu `2026-12-10-apssh-design.md`: architektura/proveditelnost a bezpečnost.
Níže roztříděno: co se do návrhu zapracuje, a co rozhoduje uživatel.

> **Poznámka (v4):** review se týká verze v2 se serverem v Go a rourou JSON ke GUI. Body 4–6, 9, 18,
> 19 a 21 zmiňují Go (`x/crypto`, `go mod vendor`, stdin) – v návrhu v3/v4 jsou nahrazené adaptérem
> libssh + mbedTLS v `ithaca-lib` (jeden proces, snímky a příkazy); věcná podstata nálezů platí dál.

## A. Zapracuje se do návrhu (technické opravy)

| # | Nález | Úprava návrhu |
|---|---|---|
| 1 | Schválení až po ověření a „držení kanálů ve frontě“ je křehké; `PublicKeyCallback` se volá i pro jen nabízené klíče (CVE-2024-45337) | Schvalování **uvnitř ověření**: po klíči následuje keyboard-interactive bez otázek s textem „Čekám na schválení na Macu, kód 4821“; dokud uživatel nepotvrdí, spojení není ověřené a protokol sám zakáže kanály. Otisk klíče jen z `Permissions` po ověření. `x/crypto` ≥ 0.31. Ověřit spikem chování `BatchMode=yes` (git, VS Code). |
| 2 | Při víc žádostech nebo ukradeném klíči jde schválit špatné spojení | Kód žádosti v dialogu i u klienta; každé rozhodnutí vázané na náhodné id žádosti + id běhu serveru; vždy jen jeden dialog, ostatní ve frontě viditelně; Povolit jen klikem (ne Enter/mezerník), vstup ignorován ~1 s; reverzní DNS označené „neověřeno“; tlačítko „zamítnout a blokovat klíč na N minut“; podpora FIDO klíčů (`sk-ssh-ed25519`). |
| 3 | Port 22 jde jako ne-root bindnout **jen na wildcard** (ověřeno na tomto Macu) – server poslouchá i na VPN | Přijmout spojení jen když **místní adresa** socketu patří povolenému rozhraní `en*` **a** zdrojová adresa je v povolené síti; normalizace IPv4-mapped adres; link-local IPv6 zahodit. |
| 4 | Okno mezi změnou sítě a `set` z GUI; co platí před prvním `sync` | Server do prvního `sync` nenaslouchá; při každém accept kontroluje i aktuální rozhraní sám (standardní knihovna Go), seznam z GUI je druhá podmínka. |
| 5 | Snímky obrazovky nemají cestu GUI → server; velké řádky na stdin rozbijí schvalování | `screen` v ithaca-lib vrací zmenšený JPEG; GUI zapisuje snímky do kruhu souborů a posílá jen malý `set screen.frame {seq, path}`; řádky na stdin vždy malé. Do protokolu události „divák otevřen/zavřen“. Prohlížeč: MJPEG (`multipart/x-mixed-replace`), bez WebP a bez cizí WebSocket knihovny. |
| 6 | `state` je „poslední vyhrává“ – přírůstky a žádosti by se ztrácely | `state.data` = vždy malý úplný snímek (stav, sítě, čekající žádosti, spojení, viditelná mřížka vybraného kanálu). Historie a přepis jen přes soubory `path` s jedinečným jménem. Popsat v `apssh-events.md`. |
| 7 | Přepis: neomezená paměť, přetáčení = přehrát od začátku, mřížka 100 kB JSON | Odrolované řádky se už nemění → posílat jako text + atributové úseky, GUI je cachuje; jen živá obrazovka je mřížka (RLE úseky). Klíčové snímky emulátoru pro přetáčení. Strop na relaci (kruhový buffer) + značka „zkráceno“. Rozměry pty max. ~1000. |
| 8 | Hesla ve vstupu | **Vstup se automaticky maskuje, když má pty vypnuté ECHO** (výzva hesla); jinak zobrazen jako escapované bajty, ne přes emulátor. |
| 9 | Přepisy mohou utéct na disk přes log procesu / dočasné soubory | Serveru nenastavovat `log_file`; řádky server → GUI pod 1 MiB; soubory v soukromé složce 0700, 0600, mazat po přečtení a při ukončení. |
| 10 | Webové rozhraní obrazovky: jakákoli stránka v prohlížeči klienta se připojí na `localhost:8443` (cross-site WebSocket hijacking) | Kontrola `Host` a `Origin`; jednorázový token na spojení (cookie `HttpOnly; Secure; SameSite=Strict`), URL s tokenem vypíše `ssh mac apssh-view`. |
| 11 | Zachytávání `127.0.0.1:8443` zastíní skutečnou službu; porovnání řetězců jde obejít (`127.1`, `::ffff:127.0.0.1`) | Zachytávat **vyhrazené pseudo-jméno** `apssh` (např. `ssh -L 8443:apssh:443 mac`), ne skutečný port. Vypnuté rozhraní = tunel odmítnout. |
| 12 | Vlastní CA | Omezení jmen kritické, pathlen 0; listový certifikát ≤ 825 dní se serverAuth a automatickou obnovou; zvážit smazání klíče CA po vydání. |
| 13 | Vzdálené shelly dědí oprávnění macOS (TCC) aplikace – i Nahrávání obrazovky | Snímání obrazovky v samostatném pomocném procesu; shelly spouštět se zřeknutím odpovědnosti (`responsibility_spawnattrs_setdisclaim`). V nastavení přehled potřebných oprávnění (Plný přístup k disku, Místní síť) se stavem. |
| 14 | Dialog „nad čímkoli“ z okna SDL nejde (macOS 14+ nedovolí aplikaci na pozadí vytáhnout se dopředu) | `desktop` dodá nativní plovoucí panel (všechny plochy) / akční oznámení + `requestUserAttention`. Zamčená obrazovka = nejde schválit (uvést). |
| 15 | App Nap a uspání | Během běhu `beginActivity`, při aktivních spojeních zabránit uspání. |
| 16 | DoS před ověřením | Termín na handshake, strop souběžných neověřených spojení (celkem i na IP), `MaxAuthTries`, strop čekajících žádostí, slučování záznamů historie. |
| 17 | Neošetřené požadavky, přepínače | Explicitní seznam povolených typů kanálů a požadavků; přepínače z GUI vynucuje server; `-R` jen na 127.0.0.1; agent a `-R` výchozí vypnuto. |
| 18 | Integrita roury GUI ↔ server | Potomci nedědí fd 0/1 (test `ls -l /dev/fd` v relaci); server při EOF na stdin ukončí všechny relace; ukončování po skupinách procesů s kontrolou času startu (do `ithaca::process`), ne podle seznamu PID. |
| 19 | Pinování Go závislostí `replace` + `-mod=mod` offline neprojde a nic neověřuje | `go mod vendor` (`-mod=vendor`, `GOTOOLCHAIN=local`), kopie stále v `3rd-party/` – ověřit spikem napojení (symlink / `-o`). Otisky kopií kontrolovat **při každém buildu**; `deps` pouští `govulncheck`. |
| 20 | Písmo terminálu nemá rámečky, bloky, braille | Rozšířit rozsahy písma Mono v ithaca-lib. |
| 21 | Testy | Sdílené zlaté soubory JSON Lines pro Go i C++; jeden end-to-end test (C++ služba + Go server + `/usr/bin/ssh`); doplnit případy výše. |
| 22 | Drobnosti | přihlašovací shell přes `dscl`/`getpwuid`; sftp přes `RequestServer` (log operací); emulátor pasivní (nepíše do pty); host key – nabídnout řádek `known_hosts`; přegenerování s varováním; soubory 0600. |

## B. Na rozhodnutí uživatele

1. **Divák obrazovky** – obě review doporučují: výchozí stav vypnuto a **samostatné potvrzení**
   na Macu, když se na spojení poprvé otevře přenos obrazovky (obrazovka ukazuje i okno apssh
   s přepisy ostatních relací). Dosud platí „stačí schválení spojení, výchozí zapnuto“.
2. **Podpis aplikace** – místní certifikát vyžaduje jednorázové ruční potvrzení důvěry v klíčence
   a není ověřené, že oprávnění přežijí přeložení. Alternativa: bezplatná identita „Apple
   Development“ (osobní tým v Xcode přes Apple ID). Obojí ověřit spikem.
3. **Automatická důvěra v aktuální síť** – v kavárně / hotelu se automaticky „povolí“ cizí síť
   a rozsahy 192.168.1.0/24 jsou doma i jinde stejné. Varianta: povolovat jen sítě, které uživatel
   jednou označí jako důvěryhodné (podle brány / SSID), jinak nenaslouchat.
4. **Schválení = plný přístup k účtu** – schválená relace může změnit nastavení apssh, přidat si
   klíč, nainstalovat si cokoli. Přijmout a zdokumentovat, nebo chránit nastavení (podpis v klíčence)
   a binárku serveru (kontrola podpisu před spuštěním)?
