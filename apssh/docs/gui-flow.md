# Rozložení webového rozhraní `apssh gui` podle pořadí použití

Návrh vychází z prvního nasazení: kdo začíná, potřebuje relay, připojení, účet a schválení, ale to vše
bylo schované ve „Službě“ (až předposlední položka menu) a „Přidat zařízení…“ jen ukazovalo informační okno.
Cíl: první věc, kterou uživatel potřebuje, je v rozhraní první. Žádný nový stav služby, vše se čte z
existujícího `status` (viz [apssh_local_ui.md](apssh_local_ui.md)).

## Nové pořadí navigace

| # | Položka | Dřívější | Poznámka |
|---|---------|----------|----------|
| 1 | **Připojení** (Setup) | Služba | průvodce nahoře, pod ním relay, účet, příkazy z mých zařízení, log; adresa `#view=service` zůstává |
| – | oddělovač | | |
| 2 | Zařízení | Zařízení | karty zařízení, tlačítko „Spustit příkaz…“ je na kartě zařízení |
| – | oddělovač | | |
| 3 | Soubory | | akce |
| 4 | Tunely | | akce |
| 5 | Spojení (Sessions) | | akce; terminál odkazuje na `apssh shell <zařízení>` |
| 6 | Příchozí | | jen role server/both |
| 7 | Mapa | | akce |
| – | oddělovač | | |
| 8 | Nastavení | Nastavení | |

Při prvním načtení stránky (profil bez účtu, nebo průvodce nedokončený) se otevře **Připojení**; u profilu
s účtem se otevře **Zařízení**.

## Průvodce prvním připojením

Karta „Průvodce“ je nahoře v části Připojení (a na Zařízeních zůstává krátký odkaz na ni místo dnešní karty
s nabídkou). Má pět kroků, vždy je zvýrazněn první nedokončený. Každý krok čte jen existující stav:

| Krok | Hotovo když | Aktuální, když | Co ukazuje a umí |
|------|-------------|----------------|------------------|
| 1 Relay a jméno zařízení | `settings.relay` neprázdné | relay prázdné | dvě pole (relay, jméno), „Uložit a pokračovat“ (`settings`) |
| 2 Připojení | `connected` | relay je, `connected` ne | stav (`link`, `attempt`, `close_reason`), tlačítko Připojit (`connect`) / Odpojit |
| 3 Účet | `registration = registered` | připojeno, `registration = unregistered`, nebo `pending` je `registration_*` nebo `device_add_waiting_code` | dvě volby: „Založit nový účet…“ a „Přidat k existujícímu účtu…“; u prvé stálé varování (níže) |
| 4 Schválení | `registration = registered` | `pending` = `device_add_waiting_pairing` nebo `device_add_waiting_approval` | párovací kód (`pairing_code_display`), „Kód souhlasí“, nebo „Čekám na schválení na jiném zařízení“; při zakládání nového účtu se krok nepoužije („netřeba“) |
| 5 Hotovo | `registration = registered` a `pending = none` | – | tlačítko „Přejít na Zařízení“ |

Stav `registration = lost` (účet ztracen) vyplní krok 3 jako chybový: text „Relay toto zařízení v účtu nezná“
a tlačítko **Smazat účet z profilu a přidat znovu…** (potvrdí, zavolá `account/reset`, vrátí průvodce na
krok 3 s volbou „Přidat k existujícímu účtu“). Stejné tlačítko je i v kartě na stránce Zařízení.

E-mail, kód z autentikátoru, kód z e-mailu a párovací kód se zadávají v dosavadním okně registrace
(`account_dialog`); průvodce ho otevře a ukazuje, v jakém kroku okno je (`pending`).

Průvodce **hotový** (`registered`, nic nečeká): karta se schová, zbývá jeden řádek
„Nastavení hotovo – připojeno k relay X“ s odkazem na Zařízení (při odpojení „… nepřipojeno“ + tlačítko Připojit).

## Varování před novým založením účtu

Id účtu vychází z e-mailu, takže „Založit nový účet“ se stejným e-mailem účet na relay nahradí a ostatní
zařízení hlásí „Účet ztracen“. Relay se nemění a neprozrazuje, zda e-mail zná, proto je varování **vždy stejné**:

> Pokud už účet máš, zvol „Přidat k existujícímu účtu“. Nové založení starý účet nahradí a ostatní zařízení
> ztratí přístup.

Anglický text (výchozí jazyk rozhraní, zdroj překladu):

> If you already have an account, choose Add to an existing account. Creating it again replaces the old account
> and the other devices lose access.

Zobrazí se pod volbou „Založit nový účet“ v průvodci a ve výzvě pro e-mail (okno registrace), kde je i
tlačítko „Místo toho přidat k existujícímu účtu“.

## Přesné důvody zakázaných tlačítek

Pod tlačítky (a v `title`) je vždy viditelný důvod; první splněná podmínka z tohoto pořadí:

| Podmínka | Text (cs) | Text (en) |
|----------|-----------|-----------|
| relay není zadán | Nejdřív zadej relay (krok 1). | First enter the relay (step 1). |
| nepřipojeno, nic se nepřipojuje | Nejdřív se připoj k relay (krok 2). | First connect to the relay (step 2). |
| připojování běží | Čekám na spojení s relay (krok 2). | Waiting for the connection to the relay (step 2). |
| `pending` ≠ none | Právě probíhá jiná operace (registrace nebo přidání) – dokonči ji nebo zruš v okně registrace. | Another operation (registration or adding) is in progress – finish or cancel it in the registration window. |

Platí pro „Založit nový účet…“, „Přidat k existujícímu účtu…“ (Registrovat…, Přidat k účtu… ve Službě).
Dále: „Přidat zařízení…“ bez účtu: „Zařízení lze přidat, až bude toto zařízení v účtu (krok 3).“;
tlačítka karty zařízení, když nejsou připojeno / zařízení offline: „Nejdřív se připoj k relay.“ /
„Zařízení je offline.“.

## Spojení / terminál

Hláška „Terminál zatím není“ zůstává, ale místo slepé uličky říká: interaktivní terminál je v příkazové
řádce: `apssh shell <zařízení>`.

## Anglické texty rozhraní (výchozí)

Angličtina je výchozí jazyk a zdroj textů, čeština je překlad (`--lang cs`, `APSSH_LANGUAGE`, volba v Nastavení).

| Místo | Text (en) |
|-------|-----------|
| menu | Setup, Devices, Files, Tunnels, Connections, Incoming, Map, Settings |
| průvodce | First connection; Relay and device name; Connect to the relay; Account; Approval and pairing code; Done; štítky „now“ / „done“ |
| krok 1 | Save and continue |
| krok 3 | Create a new account…; Add to an existing account…; Continue…; Delete account from profile and add again… |
| okno registrace | Add to an existing account instead (vedle Send e-mail) |
| hotovo | Setup is done – connected to {relay}.; Setup is done – not connected to {relay}.; Go to Devices |
| ztracený účet | Account lost: the relay does not know this device in the account (it was revoked, or the account was created again). |
| Spojení | The terminal in this window is not available yet. The interactive terminal works on the command line: `apssh shell <device>` |
