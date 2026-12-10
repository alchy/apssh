# apssh – odložené

Co je v návrhu záměrně **teď ne**, s důvodem a poznámkou pro pozdější návrat. Platný stav je
v [design.md](design.md), deník rozhodnutí v [decisions.md](decisions.md).

| Co | Proč teď ne | Poznámka pro později |
|---|---|---|
| **Linux a Android** | zatím jen macOS a Windows | porty `ithaca-lib` jsou multiplatformní, chybí adaptéry; telefon jako přijímající má malý smysl (OS omezuje běh na pozadí) |
| **Přímé sdílení složek mezi počítači** (mapování složek protějšku přes most) | pro začátek stačí Google Disk a ithaca-drive | návrh v `docs/archive/2026-12-10-apssh-design-v7.md`, kap. 6.7.7 (proud `fs` v mostě, `fsmount`, politika co nabízím / kam mapuju) |
| **Webové rozhraní obrazovky** (prohlížeč přes `ssh -L`, `web`, `pki`, MJPEG) | nahrazeno nativním mostem | návrh v archivu v7, kap. 6.7.8; vrátit jako pohled bez instalace aplikace |
| **Push notifikace** (ntfy, Gotify) | schvalování mimo počítač řeší ATAP (TOTP) | push by jen zrychlil upozornění; schvalovat by stejně musel TOTP / passkey |
| **MIDI přes most** | odloženo uživatelem | `ithaca-lib` má MIDI vstup (RtMidi), výstup ne; Windows WinMM bez virtuálních portů (Windows MIDI Services) |
| **Mikrofon k protějšku** | potřebuje virtuální zvukové zařízení = ovladač | macOS AudioServerPlugIn, Windows ovladač zvuku; instalátor se správcem už bude |
| **Hole punching** | až po relay a apssh media (M4) | jen s pádem na relay; symetrický NAT (CGNAT) neprojde; spike S8 |
| **Tunel v HTTP/2–3 a :80** | po MVP (M2) | RFC 8441, MASQUE `CONNECT-UDP`, dlouhé dotazování |
| **apssh media (UDP)** | po MVP (M2); MVP jede přes TCP v mostě | rozhodnuto: vlastní tenký protokol, FEC, šifrování jako WireGuard |
| **ATAP fáze 2 (passkey)** | po MVP (M4) | WebAuthn passkey registrovaný na počítačích, podpis výzvy |
| **Přenos klíčů přes USB / QR** | ne odložené – jen **volitelná** cesta | výchozí je obřad přidání počítače s porovnáním otisku |
| **Federace služeb** (`jindrich@a` ↔ `petr@b`) | jedna služba stačí | adresy už mají tvar `uživatel@služba`, aby federace nezměnila protokol |
| **Skupiny** (skupinové konverzace) | 1:1 kontakty stačí | MLS (RFC 9420) |
| **Dopředná bezpečnost zpráv ve schránce** | šifrování na statický klíč zařízení stačí pro start | double ratchet (jako Signal) pro chat |
| **Telefony (iOS, Android)** | navrženo, staví se s chatovou aplikací | adaptéry `ithaca-lib`, probouzení přes push Apple / Google (jen „probuď se“, bez obsahu) |
| **Chat na telefonech** | chat je vestavěný v apssh pro Mac a PC (část C); telefony později | stejné API, adaptéry iOS / Android |
