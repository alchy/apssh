# apchat – kontakty mezi účty (NÁVRH k bezpečnostní revizi)

Stav: **návrh, neimplementováno.** Nic z tohoto dokumentu ještě není v kódu; jde k nezávislé
bezpečnostní revizi. Platí zákony z `docs/spec/design.md`, kap. 0 – hlavně **zákon 2: prostředníkovi
(relay) nevěříme**, důvěru nenese nic, co vymáhá nebo podepisuje jen relay, a **zákon 3: tři kanály**
(obal relay = jen brána, apssh obal = důvěra mezi zařízeními, SSH s heslem = účet na cíli).

## 1. Model: konverzace patří lidem

- **Člověk = účet** (`user_id` `u_…`, uživatelský klíč P-256, podepsaný seznam zařízení).
- **Cíl chatu je člověk**, ne zařízení. V seznamu vlevo jsou lidé a „já (Poznámky)“. Zařízení
  člověka jsou vidět jen v detailu kontaktu.
- Konverzace:
  - `self` – Poznámky, jen moje zařízení; id = `SHA-256("apchat-self/1" ‖ 0x00 ‖ user_id)[0..16]`.
  - `contact` – dva účty; id = `SHA-256("apchat-contact/1" ‖ 0x00 ‖ min(A,B) ‖ 0x00 ‖ max(A,B))[0..16]`
    nad textovými `user_id`. Zpráva jde **všem zařízením příjemce** a **ostatním zařízením odesílatele**.
- Člověk je **online**, když je online aspoň jedno jeho zařízení.
- **Už v tomto přesunu** (hotovo v `apchat/`): klíče úložiště i API jsou podle účtů (`self`, `contact`,
  členové = dva `user_id`); druh `device` zmizel. Formát úložiště je nový (`<profil>/apchat.store`,
  štítky `apchat-*`), takže se pozdějším přidáním kontaktů nerozbije.
- **Předpoklad:** nikde není nasazená historie chatu, kterou je třeba zachovat. Chat etapy 1 žil jen
  v programu `apssh` z větve `apssh-m1` (testy, zkušební relay); jeho `apssh.chat` se nepřevádí.
  Relay chat jen směruje, nic z chatu neukládá.

## 2. Co kontakt je (na zařízení)

Záznam kontaktu (šifrovaně v `apchat.store`, stejný klíč úložiště):

| pole | význam |
|---|---|
| `user_id` | účet protějšku |
| `user_public_key` | **připnutý** uživatelský klíč (P-256, 65 B) – kotva důvěry |
| `device_list` | poslední přijatý podepsaný seznam (`[list_bytes, signature]`), pravidla přijetí jako u vlastního účtu (A6) |
| `safety_code` | otisk uživatelského klíče protějšku (64 hex, A4) |
| `verified` | uživatel porovnal kód bezpečnosti (true) / jen pozvánkou (false) |
| `state` | `pending_out` (pozval jsem) · `pending_in` (přijal jsem pozvánku, čekám) · `active` · `key_changed` · `removed` · `blocked` |
| `alias` | místní jméno (vidím jen já); jinak jméno, které si protějšek dal (nedůvěryhodný popisek, jen jako text) |
| `changed_at`, `changed_by` | pro slučování mezi mými zařízeními (kap. 8) |

## 3. Pozvánka a přijetí

Pozvánka nese **tajemství, které relay nikdy nevidí**. Proto relay nemůže podvrhnout klíč ani
jedné straně – nejvýš pozvánku zahodit.

**Kód pozvánky** = `h ‖ k` v base32 bez rozlišení velikosti (skupiny po 4 znacích, ~39 znaků):
`h` = 64 b náhodný úchyt na relay, `k` = 128 b tajemství. Zobrazí se jako text (a později QR).
Uživatel ho předá **mimo relay**: osobně, telefonem, vlastním e-mailem. „Pozvat e-mailem“ v apchat
otevře **poštovního klienta uživatele** (`mailto:`) s kódem v textu – **relay e-mail neposílá a adresu
přítele se nedozví**.

1. **A vytvoří pozvánku.** Klíč `K = HKDF-SHA256(k, info "apchat-invite/1")`, 32 B.
   `box_a = AES-256-GCM(K, nonce, aad "apchat-invite-a/1" ‖ h, bundle_A)`, kde
   `bundle_A = CBOR {user_id, user_public_key, device_list, name, created_at}`.
   A pošle relay `invite_create {handle: h, box: box_a, expires_at}` (nejvýš 7 dní, jednorázová).
2. **B zadá kód.** Pošle relay `invite_fetch {handle: h}` → dostane `box_a`. Rozšifruje klíčem `K`;
   ověří podpis seznamu klíčem z bundle a že seznam patří `user_id` z bundle. Selže-li cokoli,
   „pozvánka neplatí“ (stejný text pro neexistující, prošlou i podvrženou).
3. **B potvrdí** („Přidat ‚Jana‘? Kód bezpečnosti …“ – jméno jen jako text) → stav `pending_in`.
   B pošle `invite_accept {handle: h, box: box_b}`,
   `box_b = AES-256-GCM(K, nonce, aad "apchat-invite-b/1" ‖ h ‖ SHA-256(box_a), bundle_B)`.
   Relay pozvánku zneplatní a `box_b` doručí zařízením A (online hned, jinak schránkou).
4. **A schválí.** A rozšifruje `box_b` svým `K`, ověří seznam B. Ukáže „‚Petr‘ přijal pozvánku, kód
   bezpečnosti …“ → A potvrdí → `active`. Kontakty schvaluje uživatel na **obou** stranách.
5. **Kód bezpečnosti dvojice** (doporučené porovnání, povinné, kdykoli šel kód přes kanál, kterému
   nevěříme): `SHA-256("apchat-pair/1" ‖ 0x00 ‖ min(pkA,pkB) ‖ max(pkA,pkB))`, ukázaný celý (A4).
   Po porovnání `verified = true`. Bez porovnání chrání jen tajemství `k` (tak silně jako kanál,
   kterým šel kód).
6. Obě strany pak pošlou relay `contact_allow {peer_user_id}`; relay pustí relace mezi účty, **až když
   to povolí oba** (kap. 6). To je ochrana proti obtěžování, **ne bezpečnost** – tu nese bod 2–5.

Hrozby: relay kód nezná (nevidí `k`), takže nevyrobí platný `box_a` ani `box_b`; útočník, který kód
zachytí cestou mimo relay, se může vydávat za B → proto se ukazuje jméno a kód bezpečnosti a A musí
schválit. Opakované použití: úchyt je jednorázový, `box_b` je vázaný na `SHA-256(box_a)`.

## 4. Nová a odvolaná zařízení kontaktu, nový klíč

- **Seznam kontaktu** přijímám podle pravidel A6 **proti připnutému klíči kontaktu**: podpis vždy
  první, vyšší verze, u verze +1 řetěz `previous_list_hash`, stejná verze jen se shodnými bajty
  (jinak rozdvojení → varování, nic se nemění), nižší odmítnout.
- Odkud seznam přijde: (a) relay ho pošle po `hello` a po změně (`contact_list_update`) – jen pro
  vzájemné kontakty; (b) **zařízení si ho vymění samy** v apssh obalu na začátku relace (`version`,
  hash, při rozdílu celý seznam), takže relay může doručení jen zdržet, ne podvrhnout ani vrátit.
- **Nové zařízení** podepsané připnutým klíčem → přijmout a upozornit („Jana má nové zařízení
  ‚telefon‘“). Bez nového porovnání.
- **Odvolané zařízení** (není v novém seznamu) → jeho relace se hned zavřou, nové se odmítnou, jeho
  další zprávy se zahodí (autor mimo seznam – stejné pravidlo jako dnes u Poznámek). Starší zprávy
  zůstávají v historii.
- **Nový uživatelský klíč** (účet založen znovu): seznam podepsaný jiným klíčem se **nepřijme** → stav
  `key_changed`, relace a odesílání stojí, varování „kód bezpečnosti se změnil“. Obnova jen novou
  pozvánkou nebo porovnáním nového kódu. Relay nový klíč nemůže „schválit“.

## 5. Handshake relace s cizím účtem – jen pro chat, nikdy pro apssh

- `ControlClient` dnes odmítne příchozí relaci od zařízení mimo držený seznam vlastního účtu. Nově:
  fasáda dostane od aplikace **registr kontaktů** (`device::ContactDirectory`: `user_id` → připnutý
  klíč a přijatý seznam) a **seznam aplikací pro kontakty** (`Device::Options::contact_applications`).
  apssh dává prázdný seznam → **relace od cizího účtu odmítne vždy** (důvod `not_contact`), ať relay
  pustí cokoli. apchat dává `{"chat"}`; `"direct"` přidá fasáda (stejně jako u role client).
- Příchozí `incoming_session` od cizího účtu: `from_device_id` musí být v přijatém seznamu
  **aktivního** kontaktu a `application` v `contact_applications` – jinak odmítnout dřív, než vznikne
  noha. Údaj relay je jen nápověda.
- **apssh obal** (kanál důvěry mezi zařízeními) ověří podpisový klíč protějšku proti záznamu ze
  seznamu kontaktu; volající navíc ověří, že protějšek = `target_device_id`. Obal nese `user_id`
  a (`version`, hash) seznamu obou stran (výměna seznamů, kap. 4b).
- Relace s cizím účtem nikdy nedostane kanál SSH ani `exec`: `AccessService` přijímá jen zařízení
  vlastního seznamu (kontrola zůstává v něm, nezávisle na relay i na fasádě).
- V apchat: relace se zařízením kontaktu sdílí **jen konverzaci `contact(já, kontakt)`**; Poznámky
  a konverzace s jinými lidmi se mu nikdy nenabídnou (`sync` na cizí konverzaci = `not_member`).
  Autor zprávy musí být ze seznamu jednoho ze dvou členů.

## 6. Relay: co povolí, co uloží, co se dozví

- **Povolí** `connect` mezi účty jen když: obě strany mají hranu (`contact_allow` od obou), aplikace
  ∈ {`chat`, `direct`}, cíl online. Jinak `not_allowed` / `peer_offline` – **stejná odpověď** pro
  neexistující a cizí účet. `apssh` mezi účty nikdy.
- **Uloží:** hrany kontaktů (dvojice `user_id`, kdo povolil, kdy), pozvánky (úchyt, `box_a`, `box_b`,
  platnost – jen zašifrované bloby a jejich velikost), blokace. Nic, co by umělo podepsat nebo
  rozšifrovat.
- **Dozví se:** graf kontaktů (kdo s kým – nutné pro bránu), časy a velikosti pozvánek a relací,
  online stav (už dnes). **Ne:** obsah zpráv, jména kontaktů ani aliasy, e-mail přítele, kód `k`.
- **Meze:** `invite_create` 20 / den / účet, nejvýš 50 živých pozvánek na účet; `invite_fetch`
  30 / h / zařízení a omezení podle adresy (stávající `limits.py`); `contact_allow` 100 / den;
  `connect` mezi účty stejné meze jako uvnitř účtu.
- **Žádné výčty účtů:** žádné hledání podle e-mailu ani `user_id`; neplatný, prošlý i cizí úchyt
  dostane stejnou odpověď a stejnou dobu; úchyt má 64 b náhody.
- Audit relay: `contact_invite_created`, `contact_invite_fetched`, `contact_allowed`,
  `contact_removed` (jen `user_id`, žádný obsah).

## 7. Odebrání a blokace

- **Odebrat:** zařízení smaže kontakt (klíč, seznam) a pošle `contact_remove`; relay smaže hranu
  v obou směrech a druhé straně pošle nápovědu `contact_removed`. Moje zařízení odmítají relace hned
  podle místního stavu (ne podle relay). Historie zůstane jako archivovaná konverzace (smazat jde
  zvlášť).
- **Blokovat:** jako odebrat + místní značka `blocked` pro `user_id` i připnutý klíč: další pozvánky
  od něj se tiše zahodí. Relay dostane `contact_block` (odmítá jeho `invite_accept`) – jen proti
  obtěžování.
- Odebrání i blokace platí pro **všechna moje zařízení** (kap. 8).

## 8. Kontakty mezi mými zařízeními

Kontakty patří účtu, ne zařízení. Moje zařízení si stav kontaktů předávají **samy** v relaci `chat`
(kanál důvěry mezi vlastními zařízeními), ne přes relay: nový rámec `contact_state` (jen mezi
zařízeními téhož účtu) s celým záznamem kontaktu; slučuje se podle (`changed_at`, `changed_by`),
`blocked` / `removed` vyhrává nad starším `active`. Relay drží jen hrany (kap. 6).

## 9. Přítomnost

- „Online“ člověka = některé jeho zařízení online; relay pošle online stav zařízení **jen vzájemným
  kontaktům** (`devices_status` rozšířené o kontakty).
- Stav (dostupný / pryč / nerušit) a poznámka jdou jen od konce ke konci v relaci `chat`; viditelnost
  `hidden` = kontaktům se neposílá nic. Viditelnost podle kontaktu později.

## 10. Změny soubor po souboru (až po revizi)

**ithaca-lib (protokol, bez znalosti chatu):**
- `identity`: `contact_bundle` (CBOR, přísné dekódování), kód bezpečnosti dvojice, pravidla přijetí
  seznamu proti připnutému klíči (sdílí se s vlastním účtem); zlaté vektory.
- `control`: zprávy `invite_create`, `invite_fetch`, `invite_accept`, `contact_allow`,
  `contact_remove`, `contact_block`, `contact_list_update`, `contact_removed`; `connect` mezi účty;
  kontrola `incoming_session` proti registru kontaktů a `contact_applications`; CDDL a vektory
  (`tools/apssh/generate.py`), `docs/protocols/apssh-messages.md`.
- `secure` / `device`: apssh obal nese `user_id` a (`version`, hash) seznamu; výměna seznamů;
  `device::ContactDirectory`, `Device::Options::contact_applications`; události `ContactListChanged`,
  `ContactRemoved`.
- `events`: `contact_*` (bez jmen, aliasů a kódů pozvánek); `apssh_c` rozšíření; Python.
- `access`: test, že relace cizího účtu se ke službě nedostane.

**relay/** (jen po revizi a se souhlasem): `contacts.py` (hrany, pozvánky, blokace), `connect.py`
(brána mezi účty), `broadcast.py` (seznamy a online stav kontaktům), `limits.py`, `store.py`,
audit.

**apchat/**: `contact_store` (záznamy v `apchat.store`), rámec `contact_state`, `ChatPeer`
(sdílené konverzace podle druhu protějšku, autoři ze dvou seznamů), `ChatService` (konverzace
`contact`, přítomnost člověka), okno (seznam lidí, detail kontaktu se zařízeními, pozvat / přijmout /
porovnat kód / odebrat / blokovat), příkazy `apchat invite`, `apchat accept <kód>`, `apchat contacts`.

## 11. Testy

**Nepřátelský relay:** vymění `box_a` / `box_b` (AEAD selže, „pozvánka neplatí“); podvrhne seznam
kontaktu (podpis selže); vrátí starší seznam (odmítnut); zadrží nový seznam (výměna v obalu ho
doručí); pošle `incoming_session` od nekontaktu nebo s aplikací `apssh` (zařízení odmítne,
`not_contact`); pustí `apssh` mezi účty (odmítne fasáda i `AccessService`); lže o online stavu (jen
zobrazení); přehraje `invite_accept` (jednorázový úchyt, vazba na `box_a`); zkouší úchyty
(stejná odpověď a doba).

**Nepřátelský kontakt:** `sync` / `message` do Poznámek nebo cizí konverzace (`not_member`); zpráva
s autorem z mého účtu nebo z třetího účtu (zahozena / `origin`); záplava (meze rámců, kvóty autora);
jméno a poznámka s řídicími znaky a směrem textu (jen text, `<bdi>`); nový uživatelský klíč
(`key_changed`, nic se neposílá); pozvánka po blokaci (zahozena); `contact_state` od cizího účtu
(odmítnut – jen vlastní zařízení).

**Bez sítě:** id konverzací (zlaté vektory), kód bezpečnosti dvojice, slučování `contact_state`,
přísné dekódování `contact_bundle`.
