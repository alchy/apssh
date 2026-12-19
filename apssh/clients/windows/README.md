# `apssh` – nativní klient pro Windows

Tento adresář je připravený pro budoucí nativní desktopový klient `apssh` pro Windows (WinUI 3 /
Windows App SDK). Sdílí stejnou 3vrstvou architekturu rozhraní a vizuální identitu s nativním
klientem aplikace `apchat`.

## 3vrstvá GUI abstrakce nad C API

Klient neobsahuje žádnou logiku protokolu ani SSH – vše deleguje do společného C++ jádra přes ploché
C API (`apssh_shared` / `apssh.dll`: `ithaca/ap/ap_c.h` + `apssh/apssh_access_c.h`, souhrnně
rozhraní `apssh_c.h`).

1. **`CoreBridge/`**
   - Tenká nativní / P/Invoke vrstva nad `apssh.dll` (`ap_*` a `apssh_*`), správa životního cyklu
     zařízení, čerpání událostí na pozadí a mapování stavů a chybových kódů do view-modelů.
   - Bezpečná práce s tajemstvími (hesla a párovací kódy neukládá do logů ani na disk; po použití
     citlivé buffery nuluje).
2. **`DesignSystem/`**
   - Sdílené vizuální tokeny (barvy, typografie, rozestupy, stavové indikátory) a znovupoužitelné
     ovládací prvky sjednocené s `apchat`.
   - Zdrojové podklady loga a značky jsou ve sdílené složce repozitáře `assets/brand/`
     (`ap-logo-final-color.svg`, `ap-logo-final-outline.svg`).
3. **`Layouts/`**
   - Stránky a navigační toky nad `CoreBridge` a `DesignSystem` (Připojení a průvodce registrací,
     Zařízení, Příkazy / Terminál, Příchozí žádosti, Mapa cest, Nastavení) podle stejného toku
     jako lokální webové rozhraní v `clients/web_local/` (viz `docs/gui-flow.md`).

## Stav

Kostra adresáře; aktuálním grafickým rozhraním pro vývoj a produkci je lokální webové rozhraní
`apssh gui` (`clients/web_local/`) a řádkový klient `apssh` (`clients/cli/`).
