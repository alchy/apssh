# apssh – odložené

Co je v návrhu záměrně **teď ne**, s důvodem a poznámkou pro pozdější návrat. Platný stav je
v [design.md](design.md).

| Co | Proč teď ne | Poznámka pro později |
|---|---|---|
| **Linux – okenní aplikace; Android** | Linux je v MVP jen v terminálovém režimu (knihovna, klient i cíl, relay); okno, obrazovka a Remote Ready jen macOS a Windows | porty `ithaca-lib` jsou multiplatformní, chybí adaptéry; telefon jako přijímající má malý smysl (OS omezuje běh na pozadí) |
| **Okna aplikací na dálku a virtuální obrazovka** („naše X-Windows“: spustím aplikaci na vzdáleném počítači a dostanu jen její okno, na všech systémech) | staví na mostu a kodeku z M1d; MVP přenáší celou obrazovku, Linux je jen v terminálovém režimu | **Stupeň 1 – okno místo obrazovky:** snímat jedno okno umí veřejná rozhraní (Windows Graphics Capture, macOS ScreenCaptureKit, X11), kodek dlaždic se nemění, divák ho ukáže jako vlastní okno; slabina je vstup – systém ho posílá oknu v popředí, takže aplikace na cíli musí být vidět a ruší toho, kdo u počítače sedí. **Stupeň 2 – virtuální obrazovka oddělená od fyzické:** Linux snadno (Xvfb; novější RHEL / Rocky opouštějí X.Org – pak bezhlavý Wayland), Windows jen s ovladačem virtuálního monitoru (podepsaný, instalace se správcem), macOS jen neveřejným rozhraním – spike před rozhodnutím. Přesměrování X11 přes SSH (`ssh -X`) se nepoužije – chce X server u diváka a je pomalé. |
| **Přímé sdílení složek mezi počítači** (mapování složek protějšku přes most) | pro začátek stačí Google Disk a ithaca-drive | návrh v historii gitu (commit `882e79c`, `docs/archive/2026-12-10-apssh-design-v7.md`, kap. 6.7.7) (proud `fs` v mostě, `fsmount`, politika co nabízím / kam mapuju) |
| **Webové rozhraní obrazovky** (prohlížeč přes `ssh -L`, `web`, `pki`, MJPEG) | nahrazeno nativním mostem | návrh v archivu v7, kap. 6.7.8; vrátit jako pohled bez instalace aplikace |
| **Push notifikace** (ntfy, Gotify) | schvalování mimo počítač řeší ATAP (TOTP) | push by jen zrychlil upozornění; schvalovat by stejně musel TOTP / passkey |
| **MIDI přes most** | odloženo uživatelem | `ithaca-lib` má MIDI vstup (RtMidi), výstup ne; Windows WinMM bez virtuálních portů (Windows MIDI Services) |
| **Mikrofon k protějšku** | potřebuje virtuální zvukové zařízení = ovladač | macOS AudioServerPlugIn, Windows ovladač zvuku; instalátor se správcem už bude |
| **Tunel v HTTP/2–3** | po MVP (M2) | RFC 8441, MASQUE `CONNECT-UDP`, dlouhé dotazování |
| **apssh media (UDP)** | po MVP (M2); MVP jede přes TCP v mostě | rozhodnuto: vlastní tenký protokol, FEC, šifrování jako WireGuard |
| **ATAP fáze 2 (passkey)** | po MVP (M4) | WebAuthn passkey registrovaný na počítačích, podpis výzvy |
| **Přenos klíčů přes USB / QR** | ne odložené – jen **volitelná** cesta | výchozí je obřad přidání počítače s porovnáním otisku |
| **Federace služeb** (`jindrich@a` ↔ `petr@b`) | jedna služba stačí | adresy už mají tvar `uživatel@služba`, aby federace nezměnila protokol |
| **Skupiny přátel** | MLS je už zvolené (v11) – skupiny jsou jen další použití; v aplikaci až po chatu 1:1 | MLS (RFC 9420), mlspp |
| **Telefony (iOS, Android)** | navrženo, staví se s chatovou aplikací | adaptéry `ithaca-lib`, probouzení přes push Apple / Google (jen „probuď se“, bez obsahu) |
| **Chat na telefonech** | chat je vestavěný v apssh pro Mac a PC (část C); telefony později | stejné API, adaptéry iOS / Android |
| **Obnovovací klíč a záložní kódy** (R1 bod 7, R3) | **on-hold** (uživatel, 2026-12-12) – nejdřív postup přidání dalšího počítače | access-manager záložní kódy nemá (spec O5); uživatelský klíč je zatím jen na počítačích účtu – ztráta všech = ztráta klíče |
| **Párování v LAN bez služby** (R8: hledání v okolí, PAKE, místní režim) | **on-hold** (uživatel, 2026-12-12) – nejdřív cesta přes relay | spike S24, otevřená otázka O1; návrh v R8 zůstává |
| **Panel u počítače a ATAP pro běžné spojení** (B2) | nahrazeno heslem účtu OS na cíli (uživatel, 2026-12-12) | mechanismus (háček v L3, `Request` v L6) zůstává v protokolu; může se vrátit jako volitelná politika |
| **Sjednocení klávesových zkratek – styl Windows** (při ovládání překlad akcí, ne kláves; i místně: Mac přemapuje zkratky v celém systému, vlastní přepínač oken jako Alt+Tab) | cíl uživatele, ale po MVP; MVP má jen ⌘ ↔ Ctrl a fyzický kód | tabulka zkratek Windows × macOS na stránce (karta Zkratky); Mac: event tap + oprávnění Zpřístupnění; Windows: klávesový hook; volba stylu na kartě Ovládání, výchozí Windows |
| **H.264 / HEVC pro video na ploše** (HW kodér VideoToolbox / Media Foundation, záloha openh264; hybrid: dlaždice + video oblasti) | MVP má vlastní kodek „apssh dlaždice“ (bezeztrátový, zstd) | zapnout pro oblasti, které se mění v každém snímku (přehrávač, hra); volba na kartě Obrazovka |
| **Přístup před přihlášením** (systémová služba, agent plochy: přihlašovací obrazovka, Ctrl+Alt+Del přes `SendSAS`, UAC a zamčená obrazovka na dálku) | apssh běží jen v přihlášené relaci uživatele – start stroje a přihlášení jsou podmínka | návrh v historii gitu (krok A8 na stránce, commit `ddb5f0d` a dál); Windows: proces SYSTEM na ploše Winlogon; macOS: LaunchAgent pro LoginWindow (S16) |
| **Zvuk** (přenos zvuku z cíle: WASAPI loopback, Core Audio process tap / ScreenCaptureKit, Opus) | mimo MVP | návrh v B3 |
| **Odebrání zařízení z účtu** (`Device.remove()`, smazání kopií tajemství, rotace) | mimo MVP – v MVP se zařízení přepíše novým přidáním se stejným jménem | R3 |
| **Vlastní zařízení v místním režimu** (O1: bez účtu u relay neexistuje „stejný uživatel“; možnost „místní uživatel“ = uživatelský klíč bez služby, párování kódem v LAN, při registraci se klíč přenese) | M3 (místní režim, párování v LAN) | do té doby jde v LAN bez relay spárovat jen přítele |
| **Knihovna MLS** (O8: mlspp s vlastním poskytovatelem kryptografie nad `crypto`, nebo OpenMLS v Rustu) | M3 (chat) | spike S25 |
| **Přímé spojení v LAN (:2022)** (`Listener`, odkud přijímat, pravidlo firewallu) | po MVP – bez hledání v LAN nikdo nezná adresu; MVP jde jen přes relay | A3 cesta 1, R8 |
