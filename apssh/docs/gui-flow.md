# Tok a rozložení nativního rozhraní `apssh gui`

Rozhraní `apssh gui` ([`apssh_gui`](apssh_gui.md)) je postavené nad `ithaca::gui` a `ithaca::view`
podle pořadí skutečného použití: uživatel, který program spouští poprvé, začíná v průvodci R1/R2;
uživatel se spárovaným profilem se otevře přímo na přehledu zařízení.

## Horní lišta a 6stavová diagnostika brány

Nad všemi záložkami je trvale viditelná hlavička (aktivní účet, rychlý přepínač tmavého/světlého
motivu, stav ochrany proti snímání obrazovky) a pod ní 6stavový diagnostický pruh
`ithaca::view::diagnosticBanner` řízený stavem `ap::device::GatewayState`:

| Stav `GatewayState` | Druh `DiagnosticKind` | Chování |
|---|---|---|
| `Unconfigured` | `Info` | Výzva k nastavení adresy brány (např. `relay.example.test`) a přechod do průvodce |
| `Connecting` | `Info` | Informace o probíhajícím ověřování klíče brány a navazování spojení |
| `ConnectedPrimary` | `Success` | Potvrzení aktivního spojení s primárním relay serverem (volitelně zavíratelné) |
| `ConnectedSecondary` | `Warning` | Upozornění na failover na sekundární relay server s akcí pro návrat na primární |
| `OfflineRetrying` | `Warning` | Upozornění na výpadek spojení s tlačítkem okamžitého pokusu (`reconnectNow`) |
| `PinMismatchMitm` | `DangerLocked` | **Nezavíratelné** kritické varování se symbolem zámku při neshodě X25519 klíče brány |

## Záložky okna

1. **Průvodce (First-Run R1 / R2):**
   - Vodorovný ukazatel kroků `ithaca::view::stepHeader` (4 kroky: *1. Brána a zařízení*,
     *2. Režim R1 / R2*, *3. Ověření a QR kód*, *4. Dokončeno*).
   - Režim **R1** zakládá nový účet (vždy se zřetelným varováním, že opakované založení se stejným
     e-mailem nahradí starý účet); režim **R2** připojuje toto zařízení k existujícímu účtu přes
     64znakový párovací otisk.
   - Pravý panel v každém kroku zobrazuje standardní ISO/IEC 18004 QR kód přes
     `ithaca::view::qrCodeWidget` a tlačítko pro vložení do citlivé schránky s automatickým
     vymazáním po 30 s (`setSensitiveClipboardText`).
2. **Zařízení:**
   - Tabulka zařízení z podepsaného seznamu účtu (jméno, třída, role, online stav, přímá P2P trasa
     vs. relay, přejmenování, přechod do terminálu a okamžité odvolání zařízení z účtu).
3. **Mapa cest:**
   - Vektorové plátno `ithaca::view::Canvas` zobrazující lokální uzel, relay bránu, mezilehlé
     routery, přímé P2P linky i trasy přes relay včetně odezvy RTT v ms.
4. **Terminál:**
   - Vzdálené spuštění příkazu (`exec`) s maskovaným polem `input_password` (okamžitý přesun do
     `crypto::SecretBytes` a `crypto::secureZero` vstupního bufferu) a výstupem `stdout`/`stderr`
     v `Font::Mono`.
5. **Příchozí služba (`AccessService`):**
   - Nastavení přístupového hesla v paměti, přepínač `allow_exec` a tabulka aktivních povolení
     (`grants`) s tlačítky pro okamžité odvolání.
6. **Nastavení:**
   - Výběr z 8 klidných tmavých a světlých motivů (výchozí `NocturnoDark`), ochrana proti snímání
     obrazovky, volba přímé P2P cesty (`auto` / `off`), HTTP proxy a jazyka profilu.
