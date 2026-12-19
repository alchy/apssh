# AP Design System (Varianta 2) — DRY katalog UI komponent a implementační plán

Referenční a závazná specifikace pro implementátory nativních klientů **APChat** (iOS/macOS SwiftUI, Android Jetpack Compose, Windows WinUI 3) a desktopového klienta **APSSH**.

Vychází z vítězného interaktivního prototypu **Varianta 2 („Nordic Minimal & High-Contrast Studio“)** v [`grafika-mockup-html/variant-2/`](../../grafika-mockup-html/variant-2/index.html), 3vrstvé GUI architektury z konsensu návrhu a auditů backendové parity i UX kolizí.

---

## 1. Architektonický základ (3 vrstvy, přísné DRY)

Každý nativní klient dodržuje striktní oddělení 3 vrstev, aby šel vzhled i rozložení upravovat centrálně bez zásahu do byznys logiky či C ABI:

1. **`APCoreBridge` (ViewModels / Store):** tenký adapter nad `apchat_c.h` / `ap_c.h` (událostní callbacky, žádný polling, žádná UI logika).
2. **`APDesignSystem` (Tokeny + DRY Widgety):** jediný zdroj pravdy pro barvy, typografii, rozestupy, průsvitnost nad tapetou a všech **13 sdílených UI komponent** níže.
3. **`APLayouts` (Obrazovky):** tenké kompozice widgetů z `APDesignSystem` napojené na snímky z `APCoreBridge`.

### Závazná pravidla palety, bezpečnosti a ergonomie (Varianta 2)
- **Výchozí (primární) motiv = Tmavý (`#121316` hluboký grafit):** karty `#17181C`, linky `#262830`, text `#F4F4F5`, klidný tlumený měděný akcent `#B8643B`, zelená `#5BB982`, jantarová `#D9A756`, červená `#D97777`.
- **Světlý motiv = nulový výskyt `#FFFFFF` (strop povrchů `#EEEEEE`):** hlavní pozadí `#E3E2DE`, karty `#EEEEEE`, sekundární panel `#E8E7E3`, hover `#DFDDD8`, 1px linky `#CECBC3`, klidný měděný akcent `#9E512D`, text `#18181B`. Ve světlém motivu je spodní limit průsvitnosti nad tapetou **`--surface-alpha ≥ 0.80`** se zvýrazněným 1px rámečkem pro zachování čitelnosti a kontrastu.
- **4 volitelné klidné barevné palety (`data-palette`, kombinovatelné s Tmavým i Světlým režimem, ve Světlém VŽDY `≤ #EEEEEE`, 0 `#FFFFFF`):**
  1. **`terracotta` (Grafit & Terakota — výchozí):** Dark `#121316` + `#B8643B` / Light `≤ #EEEEEE` + `#9E512D`.
  2. **`nocturno` (Nocturno):** hluboký noční modro-černý Dark `#0B1019` / `#121926` + klidný ocelově modrý akcent `#5E84B5` / Light jemná chladná břidlicová `≤ #EAECEF` + `#446896`.
  3. **`niceday` (Nice Day):** přírodní tlumená šalvějově zelená `#5A8F70` (Light `#497A5E`) a tlumená teplá okrově-žlutá `#C2A152` (Light `#9A7D34`) — Dark `#121714` / Light teplý kámen `≤ #ECEBE4`.
  4. **`slate` (Břidlice):** klidná tmavší břidlice `#131518` + tlumený petrol akcent `#5C8A8E` / Light `≤ #E9ECEC` + `#426E72`.
  - **Všechny obrazovky včetně Hovorů (`call.1`) musí používat výhradně sémantické tokeny** (žádné hardcodované `#121316` nebo `#EA580C`).
- **Kryptografická a procesní izolace (KRITICKÉ):**
  - **Oddělené realmy `apchat` vs `apssh`:** `APDeviceRegistrationWizard` je sdílený UI widget, ale **realmy, profily, konfigurace a klíče `apchat` a `apssh` jsou vždy striktně oddělené** — registrace zařízení se nikdy nesdílí mezi oběma aplikacemi.
  - **Hardwarové klíče zařízení = ECDSA P-256** (Secure Enclave / Android Keystore / Windows TPM 2.0); **X25519** slouží výhradně pro relay/klíčovou dohodu (`service_key`).
  - **Nezávislé připnutí relay klíčů (žádné TOFU):** primární i sekundární relay mají každý **vlastní nezávislý připnutý X25519 `service_key`**.
  - **Přísná izolace TOTP enklávy:** veškerá TOTP migrace (`.aptotp`, offline multi-QR, jednorázový `otpauth://` QR) smí běžet **výhradně uvnitř TOTP enklávy** (v záložce TOTP), NIKDY z Nastavení chatu. Stejně tak `APDeviceRegistrationWizard` **NIKDY nečte živý TOTP kód z chatového jádra** — uživatel si kód ručně zkopíruje/přečte až po odemčení TOTP enklávy.
- **Značka (Loga):**
  - Tmavý motiv: `assets/brand/ap-logo-final-color.svg`
  - Světlý motiv: vysoce kontrastní tmavé `assets/brand/ap-logo-final-outline.svg`
  - Podkresová tapeta (výchozí): `assets/brand/ap-logo-final-outline.svg` (`opacity ~0.065–0.07`).
- **Ergonomie & Layout (Mobil + Desktop):**
  - Všechny primární akce a navigační tlačítka mají `minHeight ≥ 40–44 pt/dp` (`APGlobalVisibilityBar` ovládací prvky `≥ 36–40 pt`).
  - **Jednotné rozmístění:** nahoře = pouze **vyhledávání** (`Hledat...` s `✕`), dole nad dolním menu (thumb zone) = hlavní akce **`+ Přidat ...` / `Píšu sám sobě`**.
  - **Destruktivní akce (`Odebrat kontakt`, `Odvolat zařízení`, `Smazat TOTP`, `Smazat poznámku`):** VŽDY umístěny **vlevo** (mimo zónu náhodného klepnutí pravým palcem) a VŽDY chráněny potvrzením přes **`APInFrameModal`**.
  - Pořadí spodní navigace APChat: **`Kontakty · Chaty · Nastavení · TOTP`** (TOTP jako poslední, s okamžitým auto-lockem při odchodu ze záložky i při přechodu na pozadí).
  - **Desktop split (bez kolize 4 sloupců):** v sekcích **`Nastavení`**, **`TOTP`** a **`Hovor`** se levý seznam chatů/kontaktů **skryje**, aby layout zůstal čistě 2sloupcový (navigační rail + obsahová plocha/split).

---

## 2. Katalog 13 základních DRY komponent

### 1. `APWallpaperLayer`
- **Účel:** Jemný podkres (tapeta) na pozadí všech stránek aplikace + centrálně řízená průsvitnost karet/lišt nad tapetou (`--surface-alpha`: výchozí `0.90`, v tmavém motivu `0.72–1.00`, **ve světlém motivu minimálně `0.80–1.00`** se zvýrazněným rámečkem karet pro čitelnost).
- **DRY reuse:** Kořenový obal všech obrazovek APChat (Kontakty, Chaty, Konverzace, Poznámky, Nastavení, TOTP, Hovor) i APSSH.
- **Vstupy / Tokeny:** `wallpaperKind: .outline | .grid | .custom(URL) | .none`, `surfaceAlpha: Double`, `logoOpacity` (`0.065` dark / `0.07` light), `bgSurfaceGlass` + lehký blur (`5–8 pt`).

### 2. `APGlobalVisibilityBar`
- **Účel:** Pevná 3sloupcová horní lišta viditelná na všech stránkách v mřížce **`auto 1fr auto`** (středový název má `min-width: 0` + `ellipsis`, aby nikdy nepřetékal přes postranní tlačítka; klikací prvky mají hit-area `≥ 36–40 pt`).
  - **Vlevo:** dedikované tlačítko `● Online` ↔ `○ Skrytý` (klik reaguje **pouze na tomto levém tlačítku**, nikoli na celé ploše lišty) + hned za ním kompaktní klikací odznak **`⏰ HH:MM`**, pokud je zapnutý alespoň jeden aktivní budíček / připomenutí:
    - **Fronta více budíčků (chronologické řazení):** odznak vždy automaticky zobrazuje **nejbližší nadcházející budík** (případně aktuálně vyzvánějící, pokud nějaký zvoní). Pokud uživatel budík **odloží (+5 min)** a jeho nový čas se posune za jiný dřívější budíček — nebo jej potvrdí/zruší — lišta **okamžitě přepne na ten nyní nejbližší budík** (zmizí až při 0 aktivních budíčcích).
    - **Nastavený (čeká na čas buzení):** klidně svítí v teplém akcentu (`accentSoft` + `accentBorder`).
    - **Budí / zvoní (nepotvrzeno):** bliká červeně (`@keyframes alarmBadgeBlink`, respektuje *Reduce Motion*), dokud ho uživatel nepotvrdí (`Mám to ✓`), neodloží (`+5 min`) nebo nezruší.
  - **Uprostřed:** živý název aktuální sekce (`KONTAKTY`, `CHATY`, `PÍŠU SÁM SOBĚ`, `SCRATCH-PADY`, `HOVOR`, `NASTAVENÍ`, `TOTP`).
  - **Vpravo:** nezávislý přepínač `☾ Sleep` (jantarový pás). **Oddělený stav `invisible` vs `sleep`:** přepnutí `Sleep` ze stavu `Skrytý` (`invisible`) **nikdy neodhalí uživatele** (uživatel zůstává pro ostatní skrytý, dokud sám nevypne `Skrytý`).
- **DRY reuse:** Jediná horní hlavička sekcí v celé aplikaci APChat.
- **Vstupy / Tokeny:** `isInvisible: Bool`, `isSleep: Bool`, `nextActiveAlarm: AlarmSummary?`, `sectionTitle: String`, `onToggleInvisible`, `onOpenAlarm`, `onToggleSleep`.

### 3. `APSearchHeader`
- **Účel:** Jednotná horní vyhledávací lišta pod `APGlobalVisibilityBar` **vždy vybavená tlačítkem `✕` pro okamžité vymazání** a plynulým filtrováním bez ztráty fokusu vstupního pole, s volitelným spodním slotem (např. 3 stejně široké filtry `Vše / Nepřečtené / Skupiny` v Chatech nebo 3px časová lišta v TOTP).
- **DRY reuse:** Kontakty, Chaty, `Píšu sám sobě` / Scratch-pady, TOTP trezor, Přehled zařízení v APSSH.
- **Vstupy / Tokeny:** `query: Binding<String>`, `placeholder: String`, `onClear`, volitelný `bottomSlot`.

### 4. `APBottomActionDock`
- **Účel:** Pevná spodní akční lišta přichycená přímo nad dolním menu (thumb zone) se 44px celošířkovým primárním tlačítkem nebo vyváženou 2sloupcovou mřížkou (`1fr 1fr`, `gap: 8`).
- **DRY reuse:**
  - Kontakty → **nezvýrazněné (sekundární) `+ Nová skupina`** (nad) + hlavní zvýrazněné **`+ Přidat nový kontakt`** (dole, obě 44px — stejný 2tlačítkový vzor jako v `Píšu sám sobě`)
  - Detail kontaktu → `Napsat zprávu` (primární) + `Zavolat` (sekundární), zatímco destruktivní akce (`Odebrat kontakt` vlevo / `Blokovat` vpravo) jsou bezpečně oddělené výše v samostatné kartě
  - Chaty → pouze **`Píšu sám sobě`** (čistá jednoúčelová palcová lišta)
  - `Píšu sám sobě` → **`⏰ + Nový budík`** (nezvýrazněné nad) + **`+ Nová poznámka`** (hlavní dole, obě 44px)
  - Sdílené Scratch-pady → `+ Nová poznámka`
  - TOTP trezor → `+ Přidat TOTP`
- **Vstupy / Tokeny:** `primaryAction`, `secondaryAction?`, `layout: .single | .grid2 | .stack2`, `bgSurfaceGlass`, `borderSubtle`.

### 5. `APNavPillButton` & `APActionPillButton`
- **Účel:** Sjednocené zaoblené **40pt boxy** (`cornerRadius: 10`, vždy s `‹` u návratu) v horní hlavičce detailových obrazovek, aby bylo vždy jasné, že jde o tlačítko (nikdy holý text ani holá šipka `←`).
  - `APNavPillButton` (návrat zpět / Zrušit): klidný neutrální povrch `bgSubtle` + zřetelný rámeček `borderStrong`.
  - `APActionPillButton` (akce vpravo: `Upravit`, `Historie (N)`, `Detail skupiny`): stejný tvar s jemným klidným akcentním probarvením (`accentSoft` + `accentBorder` + `accent`).
- **DRY reuse:** Konverzace (`‹ Chaty`), Detail kontaktu (`‹ Kontakty` / `Upravit` / `Zrušit` / `Uložit`), Detail skupiny (`‹ Chat`), Poznámky & Scratch-pady (`‹ Chaty` / `‹ Poznámky` / `Historie`), Nastavení (`‹ Nastavení`), **zamčený TOTP trezor** (`‹ Zpět`), **`APDeviceRegistrationWizard`** (`‹ Zpět` / `Zrušit`).

### 6. `APListCardRow`
- **Účel:** Jednotný řádek seznamu s avatarem, kompaktním inline indikátorem přítomnosti přímo **před jménem** (`●` zelená = online, `☾` = sleep, `○` šedá = offline — žádné dlouhé textové štítky typu „Sleep · nesleduje telefon“ v seznamech ani v hlavičce konverzace; detail jen jako tooltip), 1řádkovým jménem (`lineLimit(1)`, `truncationMode(.tail)`), volitelným štítkem firmy `[Firma]` na témže řádku, 2. řádkem (přezdívka / náhled zprávy / `last_seen` u offline kontaktů) a pravým slotem (čas + badge nepřečtených / stav `Mute` / šipka `›`).
- **DRY reuse:** Adresář kontaktů, Seznam 1:1 a skupinových chatů, Hlavička konverzace a Detailu kontaktu, Seznam zařízení (`device_list`) v APChat i APSSH.
- **Vstupy / Tokeny:** `avatar`, `inlinePresenceMark` (`●`/`☾`/`○`), `title`, `inlineTag?`, `subtitle`, `lastSeen?`, `isMuted?`, `trailingMeta?`, `unreadCount?`, `onTap`.

### 7. `APRoundedNoteCard` + `APLinedNotebookEditor`
- **Účel:** 100 % sdílený modul pro osobní i sdílené poznámky:
  - `APRoundedNoteCard`: samostatné zaoblené boxy (`cornerRadius: 12`, `gap: 9`) s ikonou (tužka / fajfka pro checklist), názvem, 1řádkovým náhledem a datem — bez zbytečných hlaviček tabulek a počítadel. V seznamu i v editoru je k dispozici bezpečná akce **Smazat poznámku** (**vlevo**, vždy přes `APInFrameModal`).
  - `APLinedNotebookEditor`: vzdušný linkovaný poznámkový list s editovatelným názvem, dvojitou tenkou oddělovací linkou (`notepadHeaderRule`) a 32px linkovaným řádkováním (`notepadRule`), scrollujícím společně s textem; na mobilu 2 samostatné obrazovky (Seznam → Celoobrazovkový editor), na desktopu 2sloupcový split.
  - Nadpis vždy **dynamicky zobrazuje aktivní kontakt / skupinu** (nikdy natvrdo zadrátované jméno).
  - Volitelná 1řádková kompaktní lišta souběžné úpravy (`⚠ Souběžná úprava · Předchozí verze uložena | Revize (N)`) aktivní jen u sdílených Scratch-padů.
  - **Vlastní budíky v `Píšu sám sobě`:** v horní části obrazovky `Píšu sám sobě` (nebo přes čistý segmentový přepínač **`Poznámky | Budíky`**) se zobrazuje přehled vlastních aktivních i opakovaných budíků (`APEnclaveCard`) s možností úpravy a zrušení.
- **DRY reuse:** `Píšu sám sobě` (`padScope = .self`) i sdílené Scratch-pady v konverzaci (`padScope = .shared`).

### 8. `APEnclaveCard` + `APMarqueeText`
- **Účel:** Charakteristická izolovaná high-contrast karta původně navržená pro TOTP trezor:
  - 3px horní stavový proužek (`accent` / `statusOnline`),
  - velká tabular monospace hodnota (`20–24pt`, `font-variant-numeric: tabular-nums`),
  - **`APMarqueeText` (scrollování dvojí rychlostí):** souvislý plynulý nekonečný horizontální loop (`translateX(0) → -50%` se zdvojenou kopií + mezerou `36pt`), aktivovaný **jen při skutečném přetečení** a respektující `prefers-reduced-motion: reduce` / OS *Reduce Motion*. U dvouřádkových TOTP karet se používá **explicitně odlišená dvojí rychlost**: **`32 px/s`** pro horní primární název služby vs. **`24 px/s`** pro dolní sekundární účet/e-mail — lehký paralaxní rytmus vizuálně odděluje oba řádky a zlepšuje čitelnost.
  - destruktivní akce (koš) **vlevo** + `APInFrameModal`, primární tap (kopírovat / potvrdit) **vpravo**.
- **DRY reuse:**
  1. **TOTP trezor (izolovaná enkláva):** kódy bez duplicitního číselného counteru (jen plynulá časová lišta), **veškerá TOTP migrace** (`.aptotp`, offline multi-QR, jednorázový `otpauth://` QR) žije výhradně zde.
  2. **Karta Připomenutí / Budíku** v konverzaci i v `Píšu sám sobě`: velký monospace čas `09:00` + jednorázové datum nebo opakované dny `🔁 Po · St · Pá`; stejný dialog **`Jen jednou`** vs. **`Opakovaně`** se 7 klikacími kolečky `Po`–`Ne` (`repeat_weekdays_mask`). U opakovaného budíku po potvrzení (`Mám to ✓`) klient automaticky přeplánuje budík na další vybraný den v týdnu.
  3. **QR párování & ověření bezpečnostního kódu kontaktu:** plynule ujíždějící časová lišta bez číselného counteru, přepínač **`Můj QR | Naskenovat QR`**, textový fallback (**41 znaků Crockford Base32**), **64-hex (256-bit) bezpečnostní kód**, 1řádková instrukce pod QR a 3 tlačítka `Obnovit · Zrušit · Potvrdit`.
  4. **Direct Call (`call.1`):** obrazovka příchozího hovoru (`Přijmout hlas` / `Přijmout s videem` / `Odmítnout`), přepnutí audio výstupu (`Reproduktor` / `Sluchátko` / `Bluetooth`), přepnutí `Přední / Zadní kamera`, živé metriky (pásmo, RTT, PCM 48 kHz) — plně respektující světlý motiv i všechny 4 palety.

### 9. `APChatBubble`
- **Účel:** Směrové zaoblené bubliny v konverzaci (`maxWidth: 82 %`) + sdílené mediální/přílohové karty:
  - Odchozí (moje) vpravo (`cornerRadius(16, 16, 4, 16)`), příchozí vlevo (`cornerRadius(16, 16, 16, 4)`), obojí přes sémantické tokeny aktuální palety.
  - **Nedoručený stav (`delivered == false`):** jemné pomalé „dýchání“ světlosti pozadí (`±10 %`, cyklus `2.6s`, přerušovaný okraj, respektuje *Reduce Motion*) + decentní `⏳ čeká na doručení`.
  - **Direct přílohy (`≤ 8 MB`) & Inline přehrávání malých videí:** nativní inline náhled obrázku/souboru s indikací ořezání EXIF/GPS a SHA-256 ověřením. **Malé video (`≤ 8 MB`) poslané do chatu se nejprve kompletně přijme a zapíše na disk (ověřeno SHA-256) a teprve po kompletním uložení se rovnou přehraje inline uvnitř bubliny v APChat** (přes nativní přehrávač `AVPlayer` / `ExoPlayer` / `MediaPlayerElement` nad souborem v aplikačním privátním úložišti `0600`, s úklidem dočasné kopie při zamčení/odhlášení). Soubory **`> 8 MB`** automaticky přecházejí na `BlobTransfer` s rate-limiting potvrzením.
  - **Bezpečnostní banner `key_changed`:** při změně identitního klíče kontaktu výrazné neagresivní varování přímo v proudu konverzace s odkazem na opětovné QR ověření.
  - **Per-chat Mute:** v hlavičce/menu konverzace ztlumení notifikací konkrétního chatu či skupiny (`1 h` / `8 h` / `Trvale`).
- **DRY reuse & chování skupin (max 32 členů):** 1:1 konverzace i skupinové chaty (se jménem autora nad příchozí bublinou + vstupem do **Detailu skupiny**: seznam členů do max 32, role `admin` / `member`, přidání/odebrání člena, opuštění skupiny přes `APInFrameModal`). **Skupina se z pohledu UI i funkcí chová 100 % identicky jako 1:1 chat**, jen se obsah přeposílá všem členům — ve skupině tedy fungují stejně i **budíčky / připomínky**, **sdílené scratch-pady** i **přílohy (`≤ 8 MB` i `BlobTransfer`)**.

### 10. `APReadOnlyFieldCard`
- **Účel:** Karta údajů ve výchozím **Read-Only** režimu (čistý text bez `<input>`, aby při scrollu nevyskakovala klávesnice), kde každé vyplněné pole má vpravo kompaktní tlačítko **`Kopírovat`** (+ toast). Přepnutí horním tlačítkem **`Upravit`** otevře editaci nad dočasnou kopií (`draft`) s tlačítky **`Zrušit` / `Uložit`** a skryje `Kopírovat`.
- **Vlastní atributy kontaktů:** v Edit režimu lze vlastní atributy přidávat, upravovat i **mazat** (koš vlevo); v Nastavení nebo Adresáři je dostupná **globální správa schématu vlastních atributů** sdílených napříč kontakty.
- **Per-kontakt viditelnost & stavové kolize:** při aktivním globálním **`Skrytý`** (`invisible`) nebo lokálním **`Blokováno`** zobrazí per-kontakt přepínač viditelnosti jasný informační badge (např. *„Přepsáno globálním režimem Skrytý“* / *„Blokováno“*), aby uživatel přesně věděl, jak je viditelný. U offline kontaktů se zobrazuje `last_seen` (pokud jej kontakt sdílí).
- **Online alert:** čistě **systémová notifikace OS (Android heads-up notice / iOS banner)** po návratu kontaktu online z nepřítomnosti delší než **30 minut** (žádné interní pop-up UI v aplikaci).
- **DRY reuse:** Detail kontaktu (základní i vlastní atributy), Detail zařízení / uzlu v APSSH.

### 11. `APSettingsCategoryList`
- **Účel:** Skupinové nastavení ve stylu Android Settings (7 zaoblených `minHeight: 58pt` kategorií s ikonou, názvem, podtitulkem a `›`):
  1. *Registrace & Moje zařízení* (stav aktuálního zařízení, **seznam vlastních zařízení `device_list`** s bezpečným **`Odvolat` vlevo** přes `APInFrameModal`, spuštění `APDeviceRegistrationWizard`),
  2. *Připojení a Relay* (Primární + Sekundární Active-Passive failover, každý s **vlastním nezávislým připnutým X25519 `service_key`**, P2P),
  3. *Notifikace a Zvuky* (soukromí na zamčené obrazovce + výběr zvuku a `▶` náhled pro 6 kategorií),
  4. *Hovory a Audio* (Opus, Hudební PCM 48 kHz, adaptivní video, výchozí audio výstup),
  5. *Soukromí a Bezpečnost* (viditelnost, Sleep, TOTP auto-lock, biometrie, EXIF strip, správa schématu vlastních atributů),
  6. *Vzhled a Jazyk* (Tmavý/Světlý motiv, **4 klidné barevné palety**, **Tapeta pozadí + posuvník průsvitnosti**, jazyk),
  7. *Záloha účtu & Přenos* (záloha/migrace účtu a lokálního adresáře APChat; **TOTP migrace `.aptotp` / multi-QR výhradně uvnitř TOTP enklávy** se zřetelným odkazem do záložky TOTP).
- **DRY reuse:** Nastavení APChat i Nastavení zabezpečení APSSH (na mobilu Master → Detail s `‹ Nastavení`, na desktopu čistý 2sloupcový split bez seznamu chatů).

### 12. `APInFrameModal`
- **Účel:** Jednotný potvrzovací / akční dialog vycentrovaný uvnitř kontejneru aplikace (`maxWidth: 344pt`, s 50/50 44px tlačítky `Zrušit` / Primární nebo Nebezpečná akce), nikdy nepřetékající viewport.
- **DRY reuse:** „Opravdu odstranit TOTP klíč?“, „Opravdu odebrat kontakt?“, „Opravdu odvolat zařízení?“, „Opravdu smazat poznámku?“, „Opustit skupinu?“, „Přidat TOTP klíč“, „Nastavit Připomínku / Budík (`Jen jednou` / `Opakovaně` Po–Ne)“, „Vyzvánějící budík (`Potvrdit / Mám to ✓` · `Odložit +5 min` · `Zrušit`)“, „Big Transfer > 8 MB rate-limit dialog“, hostitel pro `APDeviceRegistrationWizard`.

### 13. `APDeviceRegistrationWizard`
- **Účel:** Sdílený 4krokový UI průvodce registrací a přeregistrací zařízení (ve stylu `APEnclaveCard` uvnitř `APInFrameModal`, s 4segmentovým krokovačem a 44px tlačítky `‹ Zpět` / `Další` / `Dokončit`). **Realmy, profily a klíče `apchat` a `apssh` zůstávají přísně oddělené!**
  1. **Krok 1 – Gateway / Relay:** adresa primárního a volitelně sekundárního failover relay — **každý relay má vlastní nezávislý připnutý X25519 `service_key`** (nikdy sdílený, žádné TOFU).
  2. **Krok 2 – Účet & TOTP:** účet na Gateway + zjednodušená registrace TOTP: průvodce umožní **vložit nebo naskenovat TOTP seed / `otpauth://` URI a automaticky založit první TOTP záznam pro daný realm** (`apchat` nebo `apssh`) delegací přímo do izolované TOTP enklávy (`TotpEnclavePort` — tajný seed nikdy nevstoupí do `apchat_core` ani `apssh` jádra!). Po potvrzení uživatelem enkláva zobrazí / předá jen jednorázový 6místný kód pro dokončení registrace ke Gateway.
  3. **Krok 3 – Klíč & Název zařízení:** pojmenování zařízení (např. *iPhone 16 Pro*) + vygenerování a uzamčení identitního klíče **ECDSA P-256** v hardwarové enklávě (Secure Enclave / Android Keystore / Windows TPM 2.0).
  4. **Krok 4 – Hotovo:** potvrzení registrace v daném realmu (`apchat` nebo `apssh`), zobrazení SHA-256 `device_id` otisku a návrat do Nastavení (`device_list`).
- **DRY reuse:** Sdílený UI widget pro **APChat** i **APSSH** (oddělené instance, oddělené realmy a klíče) napříč SwiftUI, Jetpack Compose i WinUI 3.

---

## 3. Implementační plán a checklist pro týmy (Apple / Android / Windows)

### Fáze 1 — `APDesignSystem` (sdílený základ před stavbou obrazovek)
- [ ] **Tokeny & 4 Palety:** Přepsat 1:1 primitivní a sémantické tokeny z `grafika-mockup-html/variant-2/design-tokens.css` (Dark default `#121316`, Light strop `#EEEEEE` bez `#FFFFFF`, 4 palety `terracotta` / `nocturno` / `niceday` / `slate`, `--surface-alpha` 0.72–1.00 dark / **0.80–1.00 light**).
  - **Apple (SwiftUI):** `APTheme.swift` (`@Environment(\.apTheme)` + `Color` assets + `Font.monospacedDigit()`).
  - **Android (Compose):** `APTheme.kt` (`CompositionLocalProvider(LocalAPColors)` + `MaterialTheme` override bez čisté bílé).
  - **Windows (WinUI 3):** `APThemeResources.xaml` (`ResourceDictionary` pro `Dark` default a `Light` `<= #EEEEEE`).
- [ ] **Loga & Tapeta:** Přibalit `ap-logo-final-color.svg` a `ap-logo-final-outline.svg` do assetů a implementovat `APWallpaperLayer`.
- [ ] **Základní stavební bloky:** Implementovat v pořadí: `APNavPillButton` / `APActionPillButton` → `APGlobalVisibilityBar` (`auto 1fr auto`, oddělené `invisible` vs `sleep`, chronologická fronta budíčků) → `APSearchHeader` (s `✕` bez ztráty fokusu) → `APBottomActionDock` → `APInFrameModal`.

### Fáze 2 — Sdílené obsahové widgety & Backendová parita (100 % DRY)
- [ ] **`APListCardRow`:** Inline indikátor `●`/`☾`/`○` před jménem, `last_seen` u offline kontaktů, per-chat `Mute` badge, nikdy nezalomí jméno na 2 řádky.
- [ ] **`APRoundedNoteCard` + `APLinedNotebookEditor`:** Sdílené pro `Píšu sám sobě` (vč. přehledu vlastních budíků + `+ Nový budík` nad `+ Nová poznámka`) i sdílené Scratch-pady (dynamický název kontaktu/skupiny, smazání poznámky vlevo přes `APInFrameModal`).
- [ ] **`APEnclaveCard` + `APMarqueeText`:**
  - Izolovaný TOTP modul (auto-lock při odchodu ze záložky i `onBackground`, **marquee dvojí rychlostí `32 px/s` vs `24 px/s`**, veškerá TOTP migrace `.aptotp` / multi-QR výhradně uvnitř TOTP enklávy).
  - Budíky & Připomínky (`Jen jednou` vs `Opakovaně` Po–Ne `repeat_weekdays_mask`, automatické přeplánování po potvrzení).
  - QR párování (`Můj QR | Naskenovat QR`, 41zn. Crockford Base32 fallback, 64-hex 256-bit kód, ujíždějící časová lišta bez číselného counteru).
  - Direct Call (`call.1`: příchozí hovor, přepnutí audio výstupu, přední/zadní kamera, respektování světlého motivu i 4 palet).
- [ ] **`APChatBubble` & Skupiny:** `undeliveredBreathe` animace, Direct přílohy `≤ 8 MB` (vč. **inline přehrávání malých videí přímo v bublině** po jejich kompletním zapsání na disk a SHA-256 ověření, v privátním úložišti `0600`) + `BlobTransfer > 8 MB`, varování `key_changed`, per-chat `Mute` (`1 h` / `8 h` / `trvale`), Detail skupiny (max 32 členů, `admin`/`member`).
- [ ] **`APReadOnlyFieldCard` & `APDeviceRegistrationWizard`:** Vlastní atributy (vč. mazání a globálního schématu), `Online alert` (čistě OS notifikace po > 30 min offline), `device_list` s `Odvolat` vlevo, ECDSA P-256 klíče, nezávislé X25519 piny pro primární i sekundární relay, přísná izolace realmu `apchat` vs `apssh`.

### Fáze 3 — Kompozice obrazovek (`APLayouts`) & Verifikace
- [ ] Sestavit 4 hlavní taby v pořadí **`Kontakty · Chaty · Nastavení · TOTP`** nad `APWallpaperLayer` + `APGlobalVisibilityBar`.
- [ ] Ověřit **Master → Detail** na mobilu vs. **čistý 2sloupcový split** na desktopu (v `Nastavení`, `TOTP` a `Hovor` skrytý seznam chatů).
- [ ] **UX & Bezpečnostní checklist před mergem:**
  - [ ] Žádný `#FFFFFF` pixel ve světlém motivu napříč všemi 4 paletami ani na obrazovce Hovoru.
  - [ ] Všechna tlačítka `≥ 40–44 pt/dp`, žádné přetékání dialogů přes šířku displeje, všechny destruktivní akce vlevo + přes `APInFrameModal`.
  - [ ] TOTP trezor se zamkne okamžitě při opuštění záložky i při přechodu na pozadí; žádná TOTP migrace ani čtení TOTP kódu mimo TOTP enklávu.
  - [ ] Realmy a klíče `apchat` a `apssh` jsou přísně oddělené (ECDSA P-256 v hardwarové enklávě, nezávislé X25519 piny relay).
  - [ ] Vyhledávání je jednotně nahoře (s `✕`), přidávání jednotně dole v `APBottomActionDock`.
