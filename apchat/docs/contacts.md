# apchat – kontakty mezi účty (NÁVRH, verze 2 po bezpečnostní revizi)

Stav: **návrh, neimplementováno.** Verze 2 zapracovává nezávislou revizi verze 1 (body R1–R14 níže
odkazují na její nálezy). Platí zákony z `docs/spec/design.md`, kap. 0 – hlavně **zákon 2: relay je
nedůvěryhodný**, důvěru nenese nic, co vymáhá nebo podepisuje jen relay, a **zákon 3: tři kanály**.
Co relay vymáhá (brána mezi účty, meze), je jen ochrana proti obtěžování a zátěži, nikdy bezpečnost.

## 1. Model: konverzace patří lidem

- **Člověk = účet**, identifikovaný **otiskem uživatelského klíče** (`user_fp` = SHA-256 se štítkem
  role `ap-user/1`, A4) – ne `user_id` od relay (R6). `user_id` je jen směrovací údaj pro relay.
- Cíl chatu je člověk. V seznamu vlevo jsou lidé a „já (Poznámky)“; zařízení člověka jen v detailu.
- Konverzace: `self` (Poznámky, jen moje zařízení) a `contact` (dva lidé). Zpráva jde všem zařízením
  příjemce; moje ostatní zařízení dostanou **jen moje zprávy** – zprávy kontaktu si každé moje zařízení
  stáhne **přímo od zařízení kontaktu** (mezi účty se nepřeposílá, R2).
- **Id konverzace contact** bude při zavedení kontaktů nad otisky klíčů:
  `SHA-256("apchat-contact/2" ‖ 0x00 ‖ min(fpA,fpB) ‖ max(fpA,fpB))[0..16]`. Dnešní kód má
  `apchat-contact/1` nad `user_id` (připraveno, nepoužité – kontakty neexistují); změna verze štítku je
  bezpečná, protože žádná konverzace contact zatím nevznikla.
- **Předpoklad migrace:** nikde není nasazená historie chatu, kterou je třeba zachovat (chat etapy 1
  žil jen ve větvi `apssh-m1`; relay chat jen směruje). Formát úložiště apchat je nový
  (`<profil>/apchat.store`, štítky `apchat-*`).

## 2. Záznam kontaktu (na zařízení, šifrovaně v `apchat.store`)

| pole | význam |
|---|---|
| `user_fp` | otisk připnutého uživatelského klíče – **klíč záznamu** |
| `user_public_key` | připnutý klíč (P-256, 65 B) |
| `user_id`, `realm` | směrování přes relay (z podepsaného seznamu kontaktu, ne od relay) |
| `device_list` | poslední přijatý podepsaný seznam `[list_bytes, signature]` + kdy přijat (stáří se ukazuje, R8) |
| `verified` | uživatel porovnal kód bezpečnosti (kap. 5); osobní pozvánka ho nastaví při schválení |
| `state` | `pending_out` (B: žádost odeslána) · `pending_in` (A: žádost čeká na schválení) · `active` · `key_changed` · `removed` · `blocked`; neúspěšné párování záznam nenechá (kap. 3.4) |
| `alias` | místní jméno; jméno od protějšku je nedůvěryhodný popisek (jen text) |
| `origin_device`, `counter` | pro slučování mezi mými zařízeními (kap. 9) |

Pravidla (R6): kontakt **nesmí** mít můj `user_fp` ani můj `user_id`; stejný `user_id` s jiným klíčem
= změna klíče (kap. 6), ne nový kontakt; zařízení kontaktu musí být **disjunktní** s mými seznamy
a se seznamy ostatních kontaktů (jinak se seznam nepřijme a ukáže se varování). Údaje o identitě,
které poslal jen relay (jméno, `user_id` bez podpisu), se nikdy neukazují jako identita.

## 3. Pozvánka

**Kód** = Crockford base32 (bez rozlišení velikosti, bez I/L/O/U) z `h ‖ k ‖ c`: `h` 64 b náhodný
úchyt, `k` 128 b tajemství, `c` 10 b kontrolní součet (jen proti překlepu při opisu, ne bezpečnost);
ve skupinách po 4 znacích (41 znaků = 205 b, 3 nadbytečné bity musí být nulové, jinak chyba).
**Pozvánka se předává jen osobně**: A ukáže kód na displeji jako **QR** (stejná hodnota je pod ním
i textem, pro počítač bez kamery se vkládá z obrázku nebo se opíše), B ho naskenuje. Žádné pozvání
e-mailem, odkazem ani zprávou: neexistuje `mailto:` ani odkaz na pozvánku, relay e-mail neposílá
a adresu přítele se nedozví. Protože A a B jsou u sebe, obě obrazovky při schvalování ukazují **kód
bezpečnosti** (kap. 5) a A **nemůže schválit, dokud nepotvrdí, že se kódy shodují** (neshoda =
odmítnout). Kontakt je tím rovnou ověřený (`verified`). Software „jen osobně“ nevynutí (QR jde vložit
z obrázku, kód opsat, QR vyfotit): skutečnou ochranou je právě toto povinné porovnání a krátké
lhůty. Kdo QR vyfotí a naskenuje dřív, nezíská nic, co by A nepoznal na neshodě kódů (kap. 3.2).

### 3.1 Klíče a boxy (R5)

Jeden klíč na směr:
`K_a = HKDF-SHA256(salt = 32×0, ikm = k, info = "apchat-invite-a/1" ‖ h)`,
`K_b = HKDF-SHA256(salt = 32×0, ikm = k, info = "apchat-invite-b/1" ‖ h ‖ SHA-256(box_a))`.
**Tvar boxu:** `box = nonce (12 B náhodných) ‖ AES-256-GCM(K, nonce, aad = "", plaintext = bundle)`
včetně 16 B značky; nic dalšího. Každý klíč zašifruje právě jeden box. `bundle` je deterministické
CBOR, dekódované přísně: `{v: 1, user_public_key: bstr 65, signed_device_list: bstr, name: tstr ≤ 64 B}`;
`user_id` a `realm` se berou **z podepsaného seznamu**, ne z bundle (R6, R14). Pole `created_at`
z verze 2 **odpadá**: hodiny dvou zařízení se nesrovnávají a čerstvost drží lhůty relay a A (3.3).

Co z toho plyne (relay je nedůvěryhodný):
- Relay nezná `k`, takže **nemůže** box_a ani box_b vyrobit, změnit, zaměnit za box jiné pozvánky
  (jiné `k` = AEAD selže) ani přečíst. `K_b` vážu na hash box_a, takže box_b patří právě k tomuto
  box_a. Relay smí box zadržet nebo přehrát: přehraný box_b zařízení A zahodí (úchyt je už
  vyřízený nebo `k` smazáno).
- Jistotu o klíči protějšku dává **jen znalost `k`** (to, kdo QR viděl) a pak porovnání kódu
  bezpečnosti. Úchyt `h` `k` neprozrazuje. Kdo zná jen `h` (relay), může box_a stáhnout a
  `invite_accept` poslat, ale nic nerozšifruje a zařízení A jeho box_b nerozšifruje (3.4).
- Kdo QR vyfotí (nebo `k` jinak zjistí) a naskenuje dřív než B, může sám poslat `invite_accept`
  s vlastním klíčem. Protože accept je jednorázový, B pak uvidí „pozvánka neplatí nebo už byla
  použita“. **A uvidí kód bezpečnosti
  útočníka a ten se neshoduje s kódem na obrazovce B** (B ukazuje kód z klíče A a vlastního klíče;
  A kód z klíče útočníka). Obrana tedy stojí na lidském porovnání, ne na kryptografii, proto
  A kód porovnává výslovně (viz Otevřené otázky 1).
- **Kolize úchytu:** `invite_create` s již použitým úchytem se odmítne stejnou odpovědí `invite_invalid`
  (ne zvláštní chybou, jinak by šlo zjišťovat obsazené úchyty); A vygeneruje nový `h`. Pravděpodobnost
  náhodné shody je zanedbatelná (64 b, nejvýš 1 živá pozvánka na účet).

### 3.2 Postup – kdo co dělá a co vidí

Dvě lhůty, obě měří relay (3.3): **QR 5 minut** od `invite_create`; **schválení 5 minut** od
doručení `invite_accept` (jako u přidání zařízení do účtu). Celé párování tedy trvá nejvýš 10 minut.

1. **A: Přidat kontakt.** A (zařízení, na kterém dialog otevřel) vytvoří `h`, `k`, `box_a` a pošle
   `invite_create {handle: h, box: box_a}`. Relay odpoví `expires_in` (≤ 300 s; čas si počítá
   sám, `expires_at` od A ignoruje) a **zruší starší živou pozvánku téhož účtu** (nejvýš jedno živé
   QR najednou; jejímu zařízení pošle `invite_cancelled`). A ukáže QR, text pod ním a odpočet.
   `k` je **jen v paměti** zařízení (na disk se nezapisuje) a smaže se při přijetí, vypršení, zavření
   dialogu i restartu aplikace. Zavření dialogu před skenem pošle `invite_cancel {handle}` – úchyt
   zanikne hned. Pozvánky se mezi zařízeními A **nesynchronizují**, schválení vyřídí zařízení,
   které QR vytvořilo.
2. **B: Přidat kontakt – naskenovat / vložit kód.** Kontrolní součet (překlep = „Kód je opsán špatně“,
   místní chyba, relay se neptá); `invite_fetch {handle}` → `box_a`; rozšifrování `K_a`; ověření
   podpisu seznamu klíčem z bundle; pravidla kap. 2 a 3.5 (vlastní účet, už kontakt, překryv zařízení,
   cizí realm). `invite_fetch` pozvánku **nespotřebuje** (B může kód zkusit znovu). Neplatný, prošlý,
   zrušený, použitý, cizí i podvržený box dá B **jedinou** hlášku „pozvánka neplatí nebo už byla
   použita“ a relay na ně odpovídá **stejně i stejně dlouho** (žádný rozdíl v odpovědi, kódu
   chyby ani době).
3. **B: potvrdí.** Dialog „Přidat ‚Jana‘?“ ukáže jméno z bundle označené jako **zadané jím samým**
   (jen návrh), pole pro vlastní jméno (`alias`) a **kód bezpečnosti**. B potvrdí → záznam
   `pending_out`; B pošle `invite_accept {handle, box: box_b}` (`box_b` šifruje `K_b`). Relay
   v jednom atomickém kroku ověří, že úchyt je živý a A online, **spotřebuje ho** (druhý souběžný
   `invite_accept` dostane `invite_invalid`), zapamatuje `accepted_at` + účet B a předá `box_b` zařízení
   A. Je-li A zrovna offline, relay vrátí `peer_offline` a úchyt **nespotřebuje** (nic se nestalo;
   „při prvním `invite_accept`“ znamená při prvním doručeném). B ukáže „druhé zařízení teď není
   dostupné, zkuste to znovu“ a QR běží dál. B dál **ukazuje kód bezpečnosti** a odpočet
   „čekám na potvrzení“.
4. **A: Pojmenujte kontakt.** Žádost (`invite_request`) nese `box_b` a zbývající sekundy
   (relativně, ne časový údaj). A rozšifruje `K_b`, ověří seznam B a pravidla kap. 2 a 3.5 a ukáže
   dialog **„Pojmenujte kontakt“** (Name the contact): jméno od B označené „zadal(a) sám(a) protějšek,
   jen návrh“, pole `alias` (A zadá vlastní), **kód bezpečnosti** velkými znaky a zaškrtnutí „Kódy se na
   obou obrazovkách shodují“. Tlačítko **Schválit** je bez alias a bez zaškrtnutí nepřístupné;
   **Odmítnout – kódy se neshodují** je vždy. Zavření dialogu = odmítnutí. Záznam je `pending_in`.
   A měří zbývající čas vlastními monotónními hodinami od přijetí žádosti, s rezervou 2 s, takže
   po uplynutí lhůty tlačítko Schválit zmizí dřív, než by ji zamítl relay.
5. **A: schválí** → `invite_done {handle}` (relay ověří: tvůrce pozvánky, `now ≤ accepted_at + 300`).
   Relay **vytvoří hranu** mezi účty (ne dřív; žádné `contact_allow`) a potvrdí. **A přejde na `active`
   až po tomto potvrzení**; když relay odpoví „prošlo“, A ukáže tutéž hlášku jako B a záznam smaže
   (jinak by měl A kontakt bez hrany). Relay pošle B `invite_result {done}` a A hned otevře relaci
   `chat` k B.
6. **B: active.** B přejde z `pending_out` na `active` až když se mu zařízení A ozve v relaci
   `chat` (ověří A obal vůči klíči z bundle, R14); relayovému `invite_result` se jen věří natolik, že
   se čeká na tuto relaci. B nemá vlastní lhůtu: dokud nepřijde výsledek, ukazuje „čekám na potvrzení“
   a po uplynutí 5 minut od `invite_accept` se **zeptá relay** (`invite_status {handle}`, odpověď má
   jen B, který žádost poslal; ostatní `invite_invalid`) – relay drží výsledek 15 min po konci
   a pak ho smaže. B nikdy sám nerozhoduje „prošlo“ z hodin.

**Zkrácený přehled pro uživatele** (totéž v plachtě `apchat.html`, kap. 19): A klikne Přidat kontakt
a ukáže QR → B ho naskenuje a potvrdí → A vidí „Pojmenujte kontakt“, porovná kód s obrazovkou B,
zadá jméno a schválí do 5 minut → oba mají kontakt.

### 3.3 Čas

- Všechny lhůty měří a vymáhá **relay svými hodinami** (jako `pairing_seconds` u přidání zařízení).
  Zařízení dostávají jen zbývající sekundy a odpočítávají je **monotónními** hodinami od přijetí;
  absolutní časy se mezi zařízeními neposílají a rozdílné hodiny nehrají roli. Zařízení jsou
  s odpočtem vždy mírně před relay (zpoždění sítě, rezerva), takže neukáží „lze schválit“, co relay
  už zamítne.
- Start 5 minut na schválení = okamžik **doručení** `invite_accept` na relay, ne okamžik, kdy A žádost
  uvidí. Při zpoždění sítě má A o pár sekund méně.

### 3.4 Co se stane při chybě (stavy a co vidí B)

| Situace | A vidí | B vidí | Relay po konci |
|---|---|---|---|
| QR vyprší nebo A zavře dialog / restart aplikace před skenem | dialog zavřen, QR zrušeno (zavření: `invite_cancel`) | při dalším `invite_fetch` / `invite_accept`: „pozvánka neplatí nebo už byla použita“ | úchyt a `box_a` smazány hned (cancel) nebo při vypršení |
| B poslal `invite_accept`, A byl offline | nic | „druhé zařízení teď není dostupné“, QR dál platí | nic se nezměnilo |
| Dva skeny téhož QR souběžně | jedna žádost | druhý: „pozvánka neplatí nebo už byla použita“ | úchyt spotřebován prvním doručeným accept |
| A odmítne (nebo zavře dialog) | záznam smazán | „pozvánka odmítnuta“ (`invite_result {rejected}`), `pending_out` smazán | záznam → výsledek `rejected` na 15 min, pak smazán |
| A neschválí do 5 minut / restart A po žádosti | „lhůta vypršela“, žádost zanikla | „Potvrzení párování je z bezpečnostních důvodů platné jen pět minut. Párování je nutné udělat znovu.“ | výsledek `expired` na 15 min, pak smazán |
| Schválení dorazí po lhůtě | tatáž hláška, záznam smazán | tatáž hláška | jako výše; hrana nevznikne |
| box_b nejde rozšifrovat nebo seznam B nesedí (útočník bez `k`, relay, poškození) | „Pozvánka byla poškozena nebo zneužita, vytvořte novou“ (QR je spotřebované), `invite_reject` | „pozvánka odmítnuta“ | jako při odmítnutí |
| B je blokovaný (kap. 10) | upozornění „tento člověk je blokován, odblokujte ho a vytvořte QR znovu“; žádost se **zahodí bez odpovědi** | po 5 minutách hláška o pětiminutové lhůtě (neprozradí blokaci) | výsledek `expired` |
| B je už kontakt, má vlastní účet, překryv zařízení, jiný realm | B: místní chyba před `invite_accept` (3.5); u A: odmítnutí | viz 3.5 | – |
| Neúspěch kdekoli před `active` | nikdy nevznikne hrana ani trvalý záznam | – | na relay zůstane nejvýš 15 min výsledek bez boxů |

Stavy záznamu kontaktu: **B** `pending_out` (odeslal žádost) → `active`; konec jinak = záznam smazán.
**A** `pending_in` (přišla žádost) → `active`; konec jinak = záznam smazán. `rejected` a `expired` nejsou
trvalé stavy, jen výsledky, které B uvidí jednou; pak se záznam smaže. `blocked`, `removed`,
`key_changed` viz kap. 6 a 10.

### 3.5 Zvláštní případy

- **B už je kontakt (`active` se stejným `user_fp`):** B při načtení QR ukáže „Tento kontakt už máte“
  a nic neposílá (QR zůstává živé); A, který by žádost obdržel, odpoví odmítnutím. Stejný `user_id`
  s **jiným** klíčem = `key_changed` (kap. 6): QR smí obnovu provést jen po porovnání kódu
  a výslovném potvrzení výměny pinu (nikdy jedním klikem).
- **B je můj vlastní účet** (stejný `user_fp` nebo `user_id` jako A): odmítne se na obou stranách
  („To je váš vlastní účet“). **Druhý účet téhož člověka** (jiný e-mail, jiný klíč) software od cizího
  nerozliší a smí být kontaktem; jeho zařízení se ale nesmí překrývat se seznamem účtu A.
- **Překryv zařízení** (zařízení z B v mých seznamech nebo u jiného kontaktu): pozvánku odmítne
  strana, která překryv zjistí první (B po `invite_fetch`, jinak A po `invite_request`); druhé straně
  se důvod neposílá, jen odmítnutí; důvod je vidět místně.
- **Cizí realm / aplikace bez kontaktů:** `invite_*` smí jen realm `apchat`; zařízení účtu `apssh`
  dostane `not_allowed`. `invite_fetch` úchytu z jiného realmu dá `invite_invalid` (ne `realm_mismatch`,
  aby nebylo poznat, že úchyt existuje).
- **A po blokaci znovu zve:** viz kap. 10 – blokaci je nutné nejdřív zrušit.

## 4. Relay: co povolí, uloží a dozví se

- **Povolí** `connect` mezi účty jen pro `chat` (ne `apssh`, ne `direct` – kap. 8), jen mezi účty
  s hranou z kap. 3.2 (krok 5) a jen na online cíl. Jinak `not_allowed`; stejná odpověď a doba pro neexistující
  i cizí účet.
- **Uloží:** hrany (dvojice `user_id`, kdy) a pozvánky: úchyt, `box_a`, zařízení tvůrce, `expires_at`
  (počítá relay), po `invite_accept` navíc účet B a `accepted_at`. **`box_b` se neukládá**, jen se předá
  online zařízení A (relay nemá schránku). Nic, co by umělo podepsat nebo rozšifrovat.
- **Kdy smaže:** `box_a` a úchyt při `invite_cancel`, nahrazení novým QR, vypršení nebo při
  `invite_accept` (pro další fetch už neplatí); zbytek záznamu (výsledek `done` / `rejected` /
  `expired`, bez boxů) 15 minut po konci, kvůli `invite_status` od B; úklid podle plánovače
  s termínem jako u přidání zařízení (`store.schedule`), po restartu relay se termíny obnoví.
  Hrana zůstává do `contact_remove` nebo resetu účtu.
- **Dozví se:** graf kontaktů, časy a velikosti, online stav. Ne obsah, jména, e-maily, `k`.
- **Kontaktům ukáže jen** `{device_id, online}` zařízení s rolí, která chat přijímá (R9); žádné
  adresy, jména, třídy ani verze.
- **Meze (zůstávají):** `invite_create` 20 / den / účet; `invite_fetch` 30 / h / zařízení
  a podle adresy; `invite_accept` 10 / h / zařízení; `connect` mezi účty jako uvnitř účtu.
  **Nejvýš jedna živá pozvánka na účet** (nové QR starou zruší), takže na relay je na účet nejvýš
  jedna živá a nejvýš 20 výsledků za 15 minut; pozvánku nelze nikomu „napsat“ – žádost dojde jen
  tomu, kdo QR zobrazuje, a jen **jedna** na QR (druhá je `invite_invalid`), takže záplava žádostí
  nevznikne. Počet hran (kontaktů) na účet je omezen na **512** (nastavitelné správcem relay, `contacts.max_edges`); při dosažení `invite_accept` vrátí `contact_limit` a okno ukáže „Dosažen limit kontaktů“.
- **Žádné výčty:** žádné hledání podle e-mailu ani `user_id`; úchyt 64 b náhody, rozdíl mezi
  neexistujícím / prošlým / zrušeným / spotřebovaným / cizím úchytem **není poznat ani v odpovědi,
  ani v době**. Rozlišení `peer_offline` vidí jen ten, kdo úchyt zná (QR).
- Realm: kontakty jen v realmu `apchat`. Aplikace mají vlastní realmy a vlastní účty (`apssh`, `apchat`);
  `invite_*` v realmu `apssh` relay odmítne `not_allowed`; úchyt z jiného realmu je `invite_invalid`;
  `connect` mezi realmy `realm_mismatch` (cross-realm není, R14).
- Blokaci jako takovou relay **nedělá**: dozví se jen `contact_remove` (kap. 10); značka blokace je místní.

## 5. Kód bezpečnosti (R7) – jediný

Kód bezpečnosti dvojice = **seřazené zřetězení otisků obou uživatelských klíčů**, každý zkrácený na
**128 bitů** (32 hex): `min(fpA,fpB)[0..16] ‖ max(fpA,fpB)[0..16]` – oba vidí totéž, nikdy se
nezkracuje společný hash dvojice. Celá hodnota (256 b) se ukazuje v QR; v textu se porovnává celá.
Jiný „kód“ kontakt nemá.

## 6. Seznamy zařízení kontaktu, nový klíč

- Přijímají se podle A6 **proti připnutému klíči**: podpis první, vyšší verze, řetěz u +1, stejná
  verze jen shodné bajty, nižší odmítnout; plus pravidla kap. 2.
- Odkud: relay po `hello` a po změně (`contact_list_update`), a **výměna v relaci `chat`** – nový
  rámec `list_state {user_fp, version, list_hash}` a `list {signed_device_list}` ve **verzi 2
  protokolu chat** (verze 1 dekóduje přísně a nový rámec nezná – R13); `user_fp` musí odpovídat
  záznamu v registru, jinak `bye invalid`.
- **Nové zařízení** → přijmout + upozornit. **Odvolané** → jeho otevřené relace se **zavřou hned**
  (služba projde relace po přijetí seznamu, R8), nové se odmítnou, další zprávy se zahodí.
- **Limit (R8):** odvolaný počítač kontaktu dál zná jeho uživatelský klíč a umí podepsat vlastní vyšší
  seznam – odvolání chrání před ztraceným telefonem, ne před ukradeným počítačem; řešení je reset
  účtu kontaktu a nová pozvánka. Detail kontaktu ukazuje **stáří drženého seznamu**.
- **Nový uživatelský klíč (R3):** `key_changed`, relace a odesílání stojí. **Obnova jen novou
  pozvánkou** (nebo porovnáním celého nového kódu bezpečnosti s výslovným varováním a potvrzením na
  dvou krocích, nikdy jedním klikem). Relay při resetu účtu smaže jeho hrany a pozvánky.

## 7. Handshake s cizím účtem – jen chat (R1)

Ověřeno v kódu: `AccessService::serve` (`apssh/src/access/remote_access.cpp`, ř. 250) kontroluje jen
**jméno aplikace**, které přichází od relay a není svázané v ap obalu; dnes to stačí jen proto, že
`ControlClient` pustí relaci jen od zařízení vlastního seznamu. Před kontakty proto knihovna musí:

1. **Svázat aplikaci v ap obalu**: jméno aplikace do prologu handshaku nohy (obě strany ho ověří),
   takže relay nemůže relaci `chat` vydávat za `apssh` ani naopak.
2. **Zapsat ověřený účet protějšku do `Session`** (`Session::peerAccount()`: vlastní / `user_fp`
   kontaktu), z ap obalu a registru kontaktů – ne z údajů relay.
3. `AccessService`, odpovídač `route` a `punch` / `direct` **odmítnou relaci, která není od vlastního
   účtu** (kontrola v nich, nezávisle na relay i na fasádě).
4. Fasáda: `Device::Options::contact_applications` (apssh prázdné → relace od cizího účtu odmítne vždy,
   důvod `not_contact`; apchat `{"chat"}`; `direct` se kontaktům **nepřidává**, R9) a registr kontaktů
   `device::ContactDirectory` (`user_fp` → klíč, seznam). Kontrola `incoming_session`: zařízení musí
   být v seznamu **aktivního** kontaktu.
5. apchat běží **pod vlastní identitou zařízení** ve vlastním procesu a profilu (už platí); apssh
   a apchat se nikdy nesdílí v jednom procesu (R1, R14).

V apchat: relace se zařízením kontaktu sdílí **jen konverzaci `contact(já, kontakt)`**; autor zprávy
od zařízení kontaktu musí být ze seznamu kontaktu a nesmí být z mého (R2 – **opraveno už teď**
v `ChatPeer::authorAllowed` s testem). Zařízení kontaktu s rolí `client` přijímají `chat` díky
`client_role_applications` (R14).

## 8. Přímá cesta – kontaktům ne (R9)

Pomocník přímé cesty (`direct`, `punch`) prozradí adresy v LAN i veřejné, nechá protějšek zkoušet
zvolené adresy a zabírá vlákna. Pro kontakty je **vypnutý**; relace s kontaktem jde vždy přes relay.

## 9. Kontakty mezi mými zařízeními (R4)

Rámec `contact_state` (jen mezi zařízeními téhož účtu, protokol chat v2). Pravidla:
- **Synchronizace nikdy nemění připnutý klíč ani nenastaví `verified`.** Nový kontakt nebo nový klíč
  z jiného mého zařízení se ukáže jako **návrh** („Telefon navrhuje přidat Janu, kód …“) a uživatel
  ho potvrdí na tomto zařízení (tím vznikne pin zde).
- Synchronizuje se jen `state` (`removed`, `blocked`), `alias` a zrušení pinu.
- Slučování podle **čítačů po zařízeních** (`origin_device`, `counter`, jen roste), ne podle času;
  `blocked`/`removed` vyhrává nad `active` téže generace.
- Zařízení s třídou telefon smí jen navrhovat, ne odebírat ani blokovat.
- Schéma: `{type: "contact_state", user_fp: bstr 32, state: tstr, alias: tstr ≤ 64 B, origin_device:
  bstr 32, counter: uint}` – přísné dekódování.

## 10. Odebrání a blokace

- **Odebrat:** smazat pin a seznam, `contact_remove` na relay (smaže hranu), otevřené relace se
  zavřou hned; historie zůstane archivovaná.
- **Blokovat:** odebrat (včetně `contact_remove` – **hrana na relay zanikne, blokace tedy spojení
  rozpojí**: blokovaný nemůže volat ani vidět `online` zařízení) + místní značka pro `user_fp`
  (a `user_id`); žádost od zablokovaného zařízení A tiše zahodí a **A ho upozorní** („tento člověk
  je blokován, odblokujte ho a vytvořte QR znovu“); B vidí jen hlášku o pětiminutové lhůtě
  (neprozradí blokaci). Vrátit se může jen **novou osobní pozvánkou**, kterou A po odblokování sám
  vytvoří; odblokování smaže jen značku, nic neobnoví. Relay o důvodu hrany neví, jen že zanikla.
- **Co vidí druhá strana:** hrana je společná, takže kdo ji smaže (odebrání i blokace), smaže ji oběma;
  druhá strana se to nedozví (žádné oznámení) a vidí kontakt jako nedostupný (`not_allowed`
  vypadá stejně jako offline). Blokaci šlo by obejít novým účtem (nový klíč = jiný `user_fp`), ale
  každé nové párování je osobní a A ho musí schválit.
- **Po opětovném párování** má dvojice stejné id konverzace (kap. 1), takže historie pokračuje.
  **Zprávy, které jedna strana napsala za doby odpojení a které se nedoručily, se po novém párování
  samy neposílají:** u autora zůstanou označené „nedoručeno – poslat znovu?“ a odešlou se jen jeho
  výslovným rozhodnutím (chrání A před zahlcením starými zprávami od odblokovaného).

## 11. Přítomnost a kvóty

- Online člověka = některé jeho zařízení online (`{device_id, online}` od relay, kap. 4); stav
  a poznámka jen od konce ke konci; `hidden` = kontaktům nic.
- **Kvóta na účet kontaktu (R10):** kromě kvót na autora i celkový strop textu a zpráv na jeden účet
  kontaktu (výchozí 32 MiB / 131072 zpráv), aby kontakt s mnoha zařízeními nezaplnil úložiště.

### 11.1 Rozhodnutí 2026-12-15: při dosažení kvóty se uživatel upozorní, nic se samo nemaže (NEIMPLEMENTOVÁNO)

Dnes (etapa 1) se po dosažení kvóty nová zpráva **odmítne** (`chat_store_failed` `quota`). Rozhodnuto
nechat toto chování a doplnit jen to, co uživateli chybí; automatické mazání nejstarších zpráv se
**odkládá** (viz níže). Důvod: žádná změna protokolu, žádná synchronizace smazaných zpráv.

- **Upozornění:** okno i příkazy ukážou při 80 % a při 100 % kvóty (úložiště, kvóta autora nebo účtu
  kontaktu) výslovnou zprávu „konverzace je plná – exportujte ji a smažte na všech zařízeních“; odmítnutá
  zpráva se neztratí, zůstane v poli k odeslání.
- **Export** konverzace do souboru (text a JSON: čas, autor, text), aby se smazáním neztratila historie.
- **Smazání konverzace** už existuje (`deleteConversation`, `apssh chat-delete`), ale je **jen
  lokální**: ostatní zařízení účtu (a u `contact` i protějšek) mají kopii a při další `sync` ji pošlou
  zpět. Upozornění to musí říct: smazat je třeba na všech zařízeních, u kontaktu na obou stranách.
  Alternativa „začít znovu“: uzavřít konverzaci a pokračovat novou (nové id), starý log se nechá být.
- **Testy:** upozornění při 80 % a 100 %, odmítnutá zpráva zůstane k odeslání, export obsahuje všechny
  zprávy v pořadí zobrazení, smazání na všech zařízeních uvolní kvótu.

**Odložená alternativa (automatické mazání nejstarších zpráv při kvótě).** Log je replikovaný a
zprávy proudu tvoří souvislou předponu (`have`, protokol kap. 1); jednostranné smazání nejstarších
by protějšek při `sync` vrátil zpět. Vyžaduje **spodní mez proudu** `low(c, o, s)`, která jen roste,
přenáší se v nové verzi protokolu chat (společně s R13) a smí ji zvednout jen autor proudu; cizí proudy
se mažou jen lokálně. Vrátit se k ní, pokud uživatelé budou na kvótu narážet často.
- Volitelně (samostatné rozhodnutí): zařízení kontaktu, které se neozvalo 30 dní, se nepočítá do
  `recipients`, aby ✓✓ šlo dosáhnout i s trvale vypnutým zařízením.

## 12. Kódy chyb (R14)

`invite_invalid` (neplatná / prošlá / zrušená / použitá / podvržená / cizí realm – jedna), `invite_expired`
(jen po `invite_accept`, hláška o pěti minutách), `invite_rejected`, `contact_exists`, `own_account`,
`not_contact`, `key_changed`, `realm_mismatch`, `contact_quota`, `peer_offline`, `not_allowed`.

## 13. Změny soubor po souboru (až po revizi verze 2)

**ithaca-lib:** `secure` (aplikace v prologu nohy; `user_fp`), `device` (`Session::peerAccount`,
`ContactDirectory`, `contact_applications`, zavírání relací po změně seznamu), `access` + `route_share`
+ `punch`/`direct` (odmítnout cizí účet), `identity` (pravidla přijetí seznamu kontaktu, disjunktnost),
`control` (`invite_create`, `invite_cancel`, `invite_fetch`, `invite_accept`, `invite_request`,
`invite_reject`, `invite_done`, `invite_result`, `invite_status`, `invite_cancelled`, `contact_list_update`, `contact_remove`, `connect` mezi účty, CDDL a vektory),
`events` (`contact_*` bez jmen a kódů), C API a Python.
**relay/** (jen se souhlasem): pozvánky, hrany, brána, rozesílání `{device_id, online}` a seznamů,
meze, smazání hran při resetu účtu.
**apchat/:** registr kontaktů v `apchat.store`, protokol chat v2 (`list_state`, `list`,
`contact_state`), `ChatPeer` (hotovo: autoři podle účtu protějšku), `ChatService` (konverzace podle
`user_fp`, kvóta na účet), okno a příkazy `apchat invite`, `apchat accept <kód>`, `apchat contacts`.

## 14. Testy

**Nepřátelský relay:** vymění `box_a`/`box_b` (AEAD selže → `invite_invalid`); podvrhne nebo vrátí
seznam (podpis / verze); zadrží seznam (výměna v relaci); `incoming_session` od nekontaktu nebo
s aplikací `apssh` / `direct` (odmítnuto, `not_contact`); relace `chat` vydávaná za `apssh` a naopak
(prolog nesedí); přehrání `invite_accept` (zařízení A zahodí); relay nabídne „nový klíč“ kontaktu
(`key_changed`, nic jedním klikem).
**Párování:** vyfocené QR naskenuje útočník dřív (A vidí jeho kód, neshoda, B dostane „neplatí“);
dva souběžné `invite_accept` (právě jeden projde); `invite_accept` při offline A (`peer_offline`, úchyt
žije); schválení v 4:59 / 5:01 po `accepted_at` (po lhůtě: žádná hrana, tatáž hláška u A i B, A
nepřejde na `active`); A restart po žádosti; zavření dialogu (`invite_cancel`, další fetch =
`invite_invalid`); druhé QR zruší první; stejná odpověď a doba pro neexistující / prošlý / zrušený /
spotřebovaný úchyt; kolize úchytu; `invite_status` od cizího účtu = `invite_invalid`; box_b bez `k`
(A: „poškozena nebo zneužita“); přehraný box_b; B už kontakt, vlastní účet, překryv zařízení;
zablokovaný B (A upozorněn, B vidí hlášku o pěti minutách); `invite_*` v realmu `apssh`; tlačítko
Schválit nejde bez zaškrtnutí a bez alias; po odebrání / blokaci spojení `not_allowed`; po 15 minutách
od konce na relay nic nezůstane kromě hrany.
**Nepřátelský kontakt:** zpráva s autorem z mého účtu nebo z třetího účtu (zahozena – test už je);
`sync` do Poznámek nebo cizí konverzace (`not_member`); seznam s mým zařízením nebo zařízením jiného
kontaktu (odmítnut); bundle s mým klíčem nebo `user_id` (odmítnut); `contact_state` od cizího účtu;
záplava nad kvótou účtu; jméno s řídicími znaky (jen text).
**Vlastní kompromitované zařízení:** `contact_state` se změnou pinu nebo `verified` (ignorováno),
budoucí čas (nehraje roli – čítače), telefon odebírá kontakt (odmítnuto).

## 15. Rozhodnutí vlastníka (původně otevřené otázky)

Rozhodnuto 2026-12-15, bez otevřených otázek:
1. **Porovnání kódu bezpečnosti: zaškrtnutí** „Kódy se na obou obrazovkách shodují“ (kap. 3.2 krok 4).
   Vědomě bez opisu skupin; kód se ukazuje velkými znaky. Riziko, že lidé srovnávají jen začátek,
   zůstává a je přijaté.
2. **Zprávy po opětovném párování:** stejné id konverzace; nedoručené zprávy z doby odpojení se samy
   neposílají, autor je pošle jen výslovně (kap. 10).
3. **Strop hran na účet: 512**, nastavitelný správcem relay (kap. 4).
4. **Odebrání ani blokace se druhé straně neoznamují** (kap. 10); blokace není odlišitelná od odebrání.
5. **B také pojmenuje A**: pole `alias` je u obou stran, jméno protějšku je jen návrh (kap. 3.2).
6. **Počet zařízení: limit jedno zařízení na účet v realmu `apchat`** (relay: `realm.apchat.max_devices = 1`,
   nová funkce první etapy; realm `apssh` zůstává bez limitu). Formát, pole `origin_device_id` a
   synchronizace Poznámek mezi vlastními zařízeními se **nemění**, takže limit jde později zvednout
   bez změny protokolu. Kontakty se staví jen pro jedno zařízení na stranu: seznamy zařízení kontaktu
   (kap. 6) a synchronizace `contact_state` mezi zařízeními (kap. 9) jsou „až při více zařízeních“.
7. **Wipe konverzace:** v první etapě jen pro **Poznámky** (limit jednoho zařízení = bez potvrzení
   druhé strany, žádné obnovení z jiného zařízení); wipe kontaktu (dohodnutá epocha s potvrzením druhé
   strany, `protocol.md` kap. 12) je součást verze 2. U kontaktů zůstává do té doby jen místní smazání.
8. **Výměna zařízení na limitu (varianta C, rozhodnuto 2026-12-15).** Při `max_devices = 1` smí účet **dočasně**
   držet druhé zařízení (limit + 1) jen jako **nahrazení**: nejvýš jedno rozpracované najednou, třetí zařízení se
   odmítne vždy a druhé se bez zapnutí (`realm.<jméno>.max_devices_replacement_hours`, výchozí 0, v ukázce `apchat`
   24) také odmítne (`device_limit`). Nahrazení se **dokončí odvoláním původního zařízení** (`revoke`; uživatel ho
   provede na kterémkoli ze dvou) – účet je pak zase na limitu. Neodvolá-li se do **24 hodin**, relay **novější**
   (nahrazující) zařízení automaticky **vyřadí**. Kvůli zákonu 2 (relay nic nepodepisuje) to znamená: relay mu zavře
   spojení (`bye revoked`), při dalším `hello` ho nevede jako zařízení účtu a v `devices_status` mu dá
   `replacement_expires_in = 0`; z podepsaného seznamu zařízení ho odstraní až `revoke` počítače účtu, který to apchat
   udělá sám po `devices_status` (dávka 2b). Do dokončení nahrazující zařízení **nemá práva ke kontaktům**: relay mu
   odmítne `invite_*`, `contact_remove`, `contact_list` i `connect` na zařízení kontaktu (`not_allowed`), kontakt se
   na ně nedostane a pozvánky mu nechodí; smí jen to, co uvnitř účtu (Poznámky se synchronizují, apssh). Hrany patří
   účtu, ne zařízení, takže po dokončení nové zařízení kontakty bez dalšího párování používá. Aplikační pravidlo na
   straně apchat: dokud `devices_status` hlásí nahrazující zařízení, UI na něm kontakty vůbec neukazuje a na původním
   nabízí „Dokončit výměnu: odvolat staré zařízení“. Kód: `relay/ap_relay/replacement.py`, `device_add.py`.

## 16. Implementace dávky 1 (relay a knihovna, 2026-12-15) – odchylky od návrhu

Hotovo: zprávy `invite_create/cancel/fetch/accept/reject/done/status`, `contact_remove`, `contact_list`,
oznámení `invite_request/cancelled/result`, hrany a pozvánky na relay (`relay/ap_relay/contacts.py`),
spojení po hraně (`ControlClient::connectContact`, brána v `connect.py`), `realm.<jméno>.contacts`,
`realm.<jméno>.max_devices`, `contacts.max_edges`, pomocníci kódu a boxů (`contact_invite.h` v knihovně),
C API, Python. Zprávy: `deps/ithaca-lib/docs/protocols/ap-messages.md`, kap. 7.3. Odchylky:

1. **`label` místo pevného „apchat“.** Knihovna nesmí obsahovat jméno aplikace (test `test_ap_no_app_names`),
   proto je předpona v `info` HKDF (`apchat-invite-a/1`, `apchat-invite-b/1`) parametr `label`, který dodá apchat.
   S `label = "apchat"` jsou bajty shodné s kap. 3.1; zlaté vektory používají `label = "demo"`.
2. **Kontrolní součet kódu** (kap. 3.1 vzorec neuváděla): prvních 10 bitů SHA-256("invite-code/1" ‖ 0x00 ‖ h ‖ k),
   kód = 41 znaků Crockford base32 po čtveřicích (`parseInviteCode` ignoruje velikost písmen, mezery a pomlčky).
3. **`realm_mismatch` není na drátě.** Cizí realm dává `invite_invalid` (úchyt) nebo `not_allowed` (spojení), aby se
   neprozradila existence; kód z kap. 12 zůstává pro aplikaci.
4. **Nové kódy:** `invite_invalid`, `invite_expired`, `contact_limit`, `device_limit`. `invite_cancel`, `invite_reject`,
   `invite_done` a `contact_remove` vracejí prázdný výsledek; `invite_cancel` cizího úchytu vrací také `ok`.
5. **Zrušení QR a živá pozvánka.** Nové QR ruší jen dosud nepřijaté (`waiting`) QR účtu; pozvánka už přijatá a čekající na
   schválení zůstává platná do konce své lhůty.
6. **`contact_limit`.** Při `invite_accept` se kontroluje jen přijímající účet; při `invite_done` oba (zakladatel se tak dozví,
   že je plný jeden z nich). Existující hrana se nepočítá znovu.
7. **`max_devices`.** Kontrola v `device_add_confirm` (po ověřeném kódu: počet zařízení účtu ≥ mez → `device_limit`) a znovu
   při schválení (nový seznam > mez); první zařízení nového účtu se nepočítá. ~~Při mezi 1 nové zařízení nepřibude.~~
   **Opraveno v dávce 2a (kap. 15, bod 8):** výjimkou je jediné nahrazující zařízení (limit + 1, lhůta
   `max_devices_replacement_hours`); bez zapnutí lhůty (výchozí 0) platí původní chování.
8. **`contact_list`** vrací jen hrany `{user_id, since}`; stav zařízení kontaktů a `contact_list_update` nejsou.
9. **Reset účtu** smaže jeho hrany a živé QR; už přijaté pozvánky vyprší samy (nejvýš 5 + 15 minut).
10. **Dávka 2a (knihovna a relay) – hotovo:** relace mezi účty (`ContactDirectory`, `Device::connectContact`,
    `Device::Options::contact_applications`, `Session::peerAccount`, vazba aplikace v prologu ap obalu, příchozí relace od
    zařízení kontaktu; odmítnutí cizince nese důvod `not_contact` místo `unknown_device`), nahrazení zařízení na limitu
    (kap. 15, bod 8; pole `replacement_expires_in` v `devices_status`). **Chybí (dávka 2b):** aplikační logika apchatu
    (záznam a stavy kontaktu, kód bezpečnosti v UI, obsluha `invite_*` s monotónními časovači, QR, okno), protokol chatu v2,
    zavření otevřených relací po změně seznamu kontaktu či odebrání, úklid vyřazeného nahrazujícího zařízení ze seznamu.
