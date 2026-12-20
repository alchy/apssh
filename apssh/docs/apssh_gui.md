# `ithaca::apssh_gui` – nativní desktopové rozhraní `apssh gui` (komponenta `apssh_gui`)

Cíl CMake `ithaca::apssh_gui` (statická knihovna v `apssh/CMakeLists.txt`, staví se při
`APSSH_WITH_GUI=ON`, což je výchozí stav na desktopu Windows, Linux a macOS; na Androidu a iOS je
`APSSH_WITH_GUI=OFF`). Vrstva L6 nad `ithaca::gui`, `ithaca::view` a fasádou `ap_device`
(s `APSSH_WITH_SSH=ON` i nad [`apssh_access`](apssh_access.md)).

## Účel

Sjednocené nativní C++20 desktopové rozhraní `apssh gui` postavené přímo nad `ithaca::gui` a
`ithaca::view` – bez vestavěného lokálního HTTP serveru, bez otevírání webového prohlížeče a bez
duplicitního WinUI 3 klienta. Aplikace nikde nevolá ImGui, SDL ani OpenGL přímo; veškeré vykreslování
jde přes kontrakt `ithaca::view::Ui` a `ithaca::view::Canvas`, takže totožný kód běží jak ve
skutečném okně (`ithaca::gui::runApp`), tak v deterministických bezokenních testech
(`ithaca::gui::AppHost` se `spec.headless = true`).

## Hlavní části rozhraní

1. **Motivy a ochrana soukromí okna:**
   - Výchozí motiv je klidný tmavý `ThemeId::NocturnoDark`.
   - Přepínač osmi klidných produkčních motivů se stropem jasu proti oslnění:
     `NocturnoDark`, `NocturnoLight`, `TerracottaDark`, `TerracottaLight`,
     `NiceDayDark`, `NiceDayLight`, `SlateDark`, `SlateLight`.
   - Přepínač ochrany okna proti snímání obrazovky a záznamu (`AppServices::setScreenCaptureProtected`
     – `NSWindowSharingNone` na macOS, `WDA_EXCLUDEFROMCAPTURE` na Windows).
2. **6stavový diagnostický pruh brány (`ithaca::view::diagnosticBanner`):**
   - Sleduje `ap::device::GatewayState` (`Unconfigured`, `Connecting`, `ConnectedPrimary`,
     `ConnectedSecondary`, `OfflineRetrying`, `PinMismatchMitm`).
   - Při detekci neshody připnutého klíče brány (`PinMismatchMitm`) vykreslí **nezavíratelný**
     červený bezpečnostní pruh `DiagnosticKind::DangerLocked` s vektorovým symbolem zámku (nikdy
     neobsahuje zavírací tlačítko).
3. **Průvodce prvním spuštěním R1 / R2 (`Průvodce`):**
   - Vodorovný ukazatel kroků `ithaca::view::stepHeader` (1. Brána a zařízení, 2. Režim R1 / R2,
     3. Ověření a QR kód, 4. Dokončeno).
   - Podporuje založení nového účtu (**R1**) i připojení zařízení ke stávajícímu účtu (**R2**),
     volitelný Zero-TOFU X25519 pin brány, schvalování čekajících žádostí jiných zařízení a
     vykreslení QR kódu párování/otisku přes `ithaca::view::qrCodeWidget`.
4. **Přehled zařízení účtu (`Zařízení`):**
   - Zobrazuje ověřený seznam zařízení účtu, jejich třídu, roli, online stav, typ trasy (přímé P2P
     vs. relay), přejmenování a okamžité odvolání zařízení z účtu (`Device::revoke`).
5. **Vizuální mapa cest (`Mapa cest`):**
   - Vlastní vektorové vykreslení na `ithaca::view::Canvas`: lokální uzel, uzel relay brány
     (např. `relay.example.test`), mezilehlé routery, přímé P2P spojení vs. trasa přes relay a
     změřená odezva RTT v milisekundách.
6. **Terminál vzdáleného příkazu (`Terminál`):**
   - Spouštění vzdáleného příkazu (`exec`) přes E2EE SSH relaci.
   - Přístupové heslo cíle se zadává přes maskované pole `input_password`; okamžitě po odeslání se
     přesune do `crypto::SecretBytes` a vstupní paměť v UI se vymaže pomocí `crypto::secureZero`.
   - Výstup `stdout` a `stderr` i otisk klíče hostitele SSH se zobrazují neproporcionálním písmem
     `Font::Mono`.
7. **Správa příchozí služby `AccessService` (`Příchozí služba`):**
   - Nastavení přístupového hesla této stanice (drženého výhradně v paměti v `AccessPassword`),
     přepínač `allow_exec` (vypnutí okamžitě zruší všechna povolení a ukončí živé relace) a tabulka
     aktivních povolení (`grants`) s okamžitým odvoláním jednotlivého zařízení i všech povolení.

## Hlavičky a zdroje

| Soubor | Obsah |
|---|---|
| `include/ithaca/apssh/gui/gui_app.h` | `GuiController`, `ApsshGuiApp`, `defaultGuiAppSpec()`, snímky stavu a výčty záložek/motivů |
| `clients/gui/controller.cpp` | neblokující čerpání událostí `Device`, pracovní vlákna pro síťové akce a správa `AccessService` |
| `clients/gui/gui_app.cpp` | vykreslení okna, diagnostického pruhu, průvodce R1/R2, mapy cest, terminálu a nastavení |

## Testy

- `tests/gui/test_gui_app.cpp` (`test_apssh_gui_gui_app`): bezokenní C++ UI testy nad
  `ithaca::gui::AppHost` (`spec.headless = true`) – výchozí motiv `NocturnoDark`, přepínání všech
  8 klidných motivů, ochrana obrazovky, všech 6 stavů `GatewayState` včetně nezavíratelného MITM
  `DangerLocked`, průvodce R1/R2 se `stepHeader` a `qrCodeWidget`, plátno mapy cest, nulování
  `input_password` v terminálu a okamžité odvolání grantu `AccessService`.
- `python/tests/test_gui.py` (`test_apssh_app_python`): spuštění nativního binárního programu
  `apssh gui --hidden --frames 3`, uložení PNG snímku přes `--screenshot`, kontrola zámku profilu
  a spojení přes autentizovanou HTTP proxy.
