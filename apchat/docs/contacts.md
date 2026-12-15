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
| `verified` | uživatel porovnal kód bezpečnosti celý (kap. 5) |
| `state` | `pending_out` · `pending_in` · `active` · `key_changed` · `removed` · `blocked` |
| `alias` | místní jméno; jméno od protějšku je nedůvěryhodný popisek (jen text) |
| `origin_device`, `counter` | pro slučování mezi mými zařízeními (kap. 9) |

Pravidla (R6): kontakt **nesmí** mít můj `user_fp` ani můj `user_id`; stejný `user_id` s jiným klíčem
= změna klíče (kap. 6), ne nový kontakt; zařízení kontaktu musí být **disjunktní** s mými seznamy
a se seznamy ostatních kontaktů (jinak se seznam nepřijme a ukáže se varování). Údaje o identitě,
které poslal jen relay (jméno, `user_id` bez podpisu), se nikdy neukazují jako identita.

## 3. Pozvánka

**Kód** = Crockford base32 (bez rozlišení velikosti, bez I/L/O/U) z `h ‖ k ‖ c`: `h` 64 b náhodný
úchyt, `k` 128 b tajemství, `c` 10 b kontrolní součet (překlep se pozná hned, R12); ve skupinách po
4 znacích (~41 znaků). **Pozvánka se předává jen osobně**: A ukáže kód na displeji jako **QR**
(stejná hodnota je pod ním i textem, pro počítač bez kamery se vkládá z obrázku nebo se opíše), B ho
naskenuje. Žádné pozvání e-mailem, odkazem ani zprávou: neexistuje `mailto:` ani odkaz na pozvánku,
relay e-mail neposílá a adresu přítele se nedozví. Kód je **jednorázový** (po prvním `invite_accept`
nebo po vypršení je neplatný). Protože A a B jsou u sebe, obě obrazovky při schvalování ukazují
**kód bezpečnosti** (kap. 5) velkými znaky a A **nemůže schválit, dokud nepotvrdí, že se kódy shodují**
(neshoda = odmítnout). Kontakt je tím rovnou ověřený. Software „jen osobně“ nevynutí (QR jde vložit
z obrázku, kód opsat): skutečnou ochranou je právě toto povinné porovnání a krátká platnost.

**Klíče (R5):** jeden na směr.
`K_a = HKDF-SHA256(salt = 32×0, ikm = k, info = "apchat-invite-a/1" ‖ h)`,
`K_b = HKDF-SHA256(salt = 32×0, ikm = k, info = "apchat-invite-b/1" ‖ h ‖ SHA-256(box_a))`.
**Tvar boxu:** `box = nonce (12 B náhodných) ‖ AES-256-GCM(K, nonce, aad = "", plaintext = bundle)`
včetně 16 B značky; nic dalšího. `bundle` je deterministické CBOR, dekódované přísně:
`{v: 1, user_public_key: bstr 65, signed_device_list: bstr, name: tstr ≤ 64 B, created_at: uint (s)}`;
`user_id` a `realm` se berou **z podepsaného seznamu**, ne z bundle (R6, R14).

1. **A vytvoří pozvánku:** `invite_create {handle: h, box: box_a, expires_at}`. Platnost
   **5 minut** (osobní pozvánka, zkráceno z 24 h v R12) a zneplatní se i dřív, když A zavře dialog s QR;
   jednorázová. **Živé je nejvýš jedno QR najednou** (zbytek mezí v kap. 4 platí). Zařízení A si drží `k` jen do přijetí, vypršení nebo zrušení, pak
   ho smaže (R11). Nevyřízené pozvánky se mezi mými zařízeními **nesynchronizují** – přijetí vyřídí
   zařízení, které pozvánku vytvořilo (R11).
2. **B zadá kód:** ověří kontrolní součet; `invite_fetch {handle}` → `box_a`; rozšifruje `K_a`; ověří
   podpis seznamu klíčem z bundle; použije pravidla kap. 2. Neplatný, prošlý, použitý i podvržený
   box dá B **„pozvánka neplatí nebo už byla použita“** (R12) – rozlišit to nejde a nemá se.
3. **B potvrdí** („Přidat ‚Jana‘? kód bezpečnosti …“) → `pending_in`; pošle
   `invite_accept {handle, box: box_b}` (`box_b` šifruje `K_b`). Relay úchyt zneplatní a `box_b` předá
   zařízení A, **jen když je online** (relay nemá schránku, R11; jinak `peer_offline` a B to zkusí
   později – úchyt do té doby zůstane platný). Od `invite_accept` běží **5 minut na schválení**
   stejně jako u přidání zařízení do účtu: A musí během nich žádost potvrdit, jinak žádost zanikne
   a úchyt zůstane zneplatněný (B potřebuje novou pozvánku, A vytvoří nové QR). B při uplynutí lhůty
   uvidí **zvláštní hlášku**: „Potvrzení párování je z bezpečnostních důvodů platné jen pět minut.
   Párování je nutné udělat znovu.“ (ne obecné „pozvánka neplatí“; A nic neodmítl).
4. **A pojmenuje kontakt a schválí do 5 minut:** po připojení B se u A objeví dialog „Pojmenujte
   kontakt“ (jméno, které si B zvolil, je označeno jako **zadané jím samým** a slouží jen jako návrh;
   A zadá vlastní jméno = `alias`), spolu s kódem bezpečnosti a souhlasem.
   Zařízení A samo hlídá jednorázovost a platnost (R11) – druhý `box_b` na stejný úchyt
   zahodí. Rozšifruje `K_b`, ověří seznam B a pravidla kap. 2, ukáže jméno a kód bezpečnosti →
   uživatel schválí (`active`) nebo odmítne (`invite_reject`; B pak dostane „pozvánka odmítnuta“ a
   záznam smaže). Po schválení A pošle `invite_done {handle}` a B přejde z `pending_in` na `active`,
   jakmile se mu zařízení A ozve v relaci `chat` (to dokazuje i A obal; R14).
5. **Brána na relay** vznikne z `invite_accept` + `invite_done` (žádné `contact_allow`, zjednodušení).

## 4. Relay: co povolí, uloží a dozví se

- **Povolí** `connect` mezi účty jen pro `chat` (ne `apssh`, ne `direct` – kap. 8), jen mezi účty
  s hranou z kap. 3.5 a jen na online cíl. Jinak `not_allowed`; stejná odpověď a doba pro neexistující
  i cizí účet.
- **Uloží:** hrany (dvojice `user_id`, kdy), pozvánky (úchyt, `box_a`, `box_b`, platnost). Nic, co by
  umělo podepsat nebo rozšifrovat.
- **Dozví se:** graf kontaktů, časy a velikosti, online stav. Ne obsah, jména, e-maily, `k`.
- **Kontaktům ukáže jen** `{device_id, online}` zařízení s rolí, která chat přijímá (R9); žádné
  adresy, jména, třídy ani verze.
- **Meze (zůstávají):** `invite_create` 20 / den / účet, nejvýš 20 živých; `invite_fetch` 30 / h / zařízení
  a podle adresy; `invite_accept` 10 / h / zařízení; `connect` mezi účty jako uvnitř účtu.
- **Žádné výčty:** žádné hledání podle e-mailu ani `user_id`; úchyt 64 b náhody.
- Realm: kontakt jen v rámci jednoho realmu (cross-realm není, R14); relay odmítne `realm_mismatch`.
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
  (a `user_id`); další pozvánky od něj zařízení tiše zahodí (B pak vidí jen hlášku o pětiminutové
  lhůtě). Vrátit se může jen **novou osobní pozvánkou**, kterou A po odblokování sám vytvoří.
  Relay o důvodu hrany neví, jen že zanikla.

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

`invite_invalid` (neplatná / prošlá / použitá / podvržená – jedna), `invite_rejected`,
`not_contact`, `key_changed`, `realm_mismatch`, `contact_quota`, `peer_offline`, `not_allowed`.

## 13. Změny soubor po souboru (až po revizi verze 2)

**ithaca-lib:** `secure` (aplikace v prologu nohy; `user_fp`), `device` (`Session::peerAccount`,
`ContactDirectory`, `contact_applications`, zavírání relací po změně seznamu), `access` + `route_share`
+ `punch`/`direct` (odmítnout cizí účet), `identity` (pravidla přijetí seznamu kontaktu, disjunktnost),
`control` (`invite_*`, `contact_list_update`, `contact_remove`, `connect` mezi účty, CDDL a vektory),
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
**Nepřátelský kontakt:** zpráva s autorem z mého účtu nebo z třetího účtu (zahozena – test už je);
`sync` do Poznámek nebo cizí konverzace (`not_member`); seznam s mým zařízením nebo zařízením jiného
kontaktu (odmítnut); bundle s mým klíčem nebo `user_id` (odmítnut); `contact_state` od cizího účtu;
záplava nad kvótou účtu; jméno s řídicími znaky (jen text).
**Vlastní kompromitované zařízení:** `contact_state` se změnou pinu nebo `verified` (ignorováno),
budoucí čas (nehraje roli – čítače), telefon odebírá kontakt (odmítnuto).
