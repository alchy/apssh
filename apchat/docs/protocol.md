# apchat – protokol chatu (relace `chat`), verze 1

Závazný popis toho, co teče **uvnitř relace mezi zařízeními** s aplikací `chat` (pole `application`
zprávy `connect`, `deps/ithaca-lib/docs/protocols/ap-messages.md`), a formátu úložiště historie
na disku. Vše v relaci je uvnitř obalu protokolu ap (`deps/ithaca-lib/docs/protocols/ap-protocol.md`,
kap. 5) – relay vidí jen, že mezi dvěma zařízeními běží relace `chat`, a velikosti a časy.
Implementace: aplikace apchat ([`api.md`](api.md), `apchat/src`); zlaté vektory
`apchat/tests/fixtures/chat-frames.json` (generátor `apchat/tools/generate_chat_fixture.py`, ctest
`test_apchat_fixture_generated`). Kontakty mezi účty: návrh [`contacts.md`](contacts.md), zatím ne.

## 1. Model

- **Konverzace patří lidem (účtům), ne zařízením.** Id 16 B. `self` (Poznámky – všechna zařízení
  mého účtu) = `SHA-256("apchat-self/1" ‖ 0x00 ‖ user_id)[0..16]`; `contact` (dva účty) =
  `SHA-256("apchat-contact/1" ‖ 0x00 ‖ menší_user_id ‖ 0x00 ‖ větší_user_id)[0..16]` – pořadí nehraje
  roli. `contact` je ve formátu a v úložišti připravená, ale bez kontaktů (kap. 11) nevzniká; návrh
  kontaktů ji převede na otisky klíčů (`apchat-contact/2`, [`contacts.md`](contacts.md) kap. 1).
- **Zpráva** je určená čtveřicí (conversation_id, origin_device_id 32 B, stream 8 B, seq). Každý autor
  píše do svého **proudu**; seq jde v proudu od 1 bez děr a každé zařízení drží z každého proudu
  souvislou předponu (`have`). Zprávy jsou neměnné a idempotentní.
- **Pořadí zobrazení** všude stejné: `(sent_at_ms, origin_device_id, stream, seq)` bajtově.
- Členové: `self` = aktuální podepsaný seznam zařízení mého účtu; `contact` = dva `user_id` (zařízení
  podle seznamů obou účtů). **Autor zprávy musí patřit k účtu protějšku relace**: vlastní zařízení předá
  jen zprávy mého účtu, zařízení kontaktu jen zprávy zařízení kontaktu; mezi účty se nepřeposílá.
- **Kdo je protějšek chatu.** Seznam zařízení aplikaci neuvádí; apchat používá roli `client`, kterou má
  ale i apssh na počítači bez přístupu zvenku. apssh relaci `chat` odmítne potichu (relay nohu po
  `leg_pair_seconds` zavře), takže volající to vidí jen jako vytočení bez otevřené relace. Po **dvou
  takových vytočeních za sebou** (ne po neúspěšném ověření) apchat zařízení hodinu za protějšek chatu
  nepovažuje: nevytáčí ho, nepočítá do příjemců ani do „čeká na doručení“ a okno ho ukazuje jako jinou
  aplikaci (log `chat_peer_not_chat`). Dřív se to zruší, když zařízení samo otevře relaci chatu.
  **Pořádné řešení** potřebuje schopnost v seznamu zařízení: pole `applications` (např. `["chat"]`)
  v `device_info`, které zařízení posílá v `hello` / při registraci a relay ukládá do podepsaného
  seznamu (podepisuje ho klíč účtu, takže ho relay nepodvrhne – změna jde přes nový seznam, ne jen
  přes údaj relay), nebo aspoň v `devices_status` (údaj relay, jen k výběru, komu volat). Obojí je
  změna protokolu knihovny i relay, proto zatím jen tento odhad volajícího. Odmítnutí role by šlo
  zrychlit i výslovnou odpovědí cíle (`session_reject` přes relay místo tichého zahození).

## 2. Rámování

```
rámec = délka (2 B, big-endian, 1 … 16384) ‖ tělo (deterministické CBOR, RFC 8949 §4.2.1)
```

Proud bajtů nemá hranice zpráv; příjemce skládá rámce z libovolně dělených kusů. Délka 0 nebo
> 16384 je chyba `frame_length`. Tělo se dekóduje přísně (nekanonický tvar, opakovaný klíč nebo
neplatné UTF-8 = `decode`), pak se kontroluje **přesná sada klíčů**, typy a meze (`field`).

## 3. Rámce (CDDL)

```cddl
; Klíče map jsou text; přesně tyto klíče, nic navíc.
frame        = hello / sync / message / ack / presence / typing / bye
conversation_id = bstr .size 16
device_id       = bstr .size 32
stream          = bstr .size 8
seq             = 1..9007199254740991                  ; 2^53 - 1
have_seq        = 0..9007199254740991
time_ms         = 0..253402300799999                   ; ms od epochy, nejvýš 9999-12-31
chat_text       = tstr .size (1..8192)                 ; bajty UTF-8; znaky viz kap. 6
note_text       = tstr .size (0..128)

hello    = { "type": "hello", "protocol_versions": [1*8 (1..65535)], "device_id": device_id }
           ; protocol_versions ostře vzestupně; device_id = odesílatel (musí být ověřený protějšek)
sync     = { "type": "sync", "conversation_id": conversation_id, "kind": "self" / "contact",
             "have": [0*64 stream_seq], "more": bool }
           ; have ostře vzestupně podle (origin_device_id, stream) bajtově, seq >= 1
stream_seq = { "origin_device_id": device_id, "stream": stream, "seq": seq }
message  = { "type": "message", "conversation_id": conversation_id, "origin_device_id": device_id,
             "stream": stream, "seq": seq, "sent_at_ms": time_ms, "text": chat_text }
ack      = { "type": "ack", "conversation_id": conversation_id, "origin_device_id": device_id,
             "stream": stream, "received": seq, "have": have_seq }
presence = { "type": "presence", "state": "available" / "away" / "busy", "note": note_text,
             "changed_at": 0..253402300799 }            ; sekundy od epochy
typing   = { "type": "typing", "conversation_id": conversation_id, "active": bool }
bye      = { "type": "bye", "reason": "idle" / "shutdown" / "disabled" / "duplicate" / "invalid"
             / "version_incompatible" / "limit" / "timeout" / "storage" }
```

| Rámec | Kdy se posílá | Co s ním příjemce udělá |
|---|---|---|
| `hello` | první rámec každým směrem hned po otevření relace, obě strany zároveň | ověří `device_id`, vybere nejvyšší společnou verzi; žádná = `bye version_incompatible` |
| `sync` | po přijetí `hello`, pro každou sdílenou konverzaci (nejdřív `self`, pak `contact`); `have` po 64, všechny rámce kromě posledního `more: true`; prázdná konverzace = jeden rámec `have: []` | sbírá `have`; konverzace je synchronizovaná po rámci s `more: false`. Druhá úplná `sync` téže konverzace = `sync_repeated` |
| `message` | zprávy, které protějšek nemá (kap. 4) | připraví, na konci dávky zapíše, pak `ack` |
| `ack` | po zápisu dávky: jeden na každý proud, ze kterého v dávce přišla aspoň jedna zpráva | uvolní okno, zvedne `peerHave`, případně ohlásí doručení |
| `presence` | po `hello` (před `sync`) a při každé změně, jen při viditelnosti `devices` | uloží do paměti do konce relace |
| `typing` | kap. 7 | „píše…“; bez obnovení do 6 s sám `active = false` |
| `bye` | poslední rámec, pak zavření relace | relace končí; důvod jde do logu a určí prodlevu dalšího pokusu |

Verze 1 posílá `protocol_versions: [1]`; vyjednaná verze je nejvyšší společná.

## 4. Synchronizace

- **Kurzor** `next[c][o,s]` = první seq, který protějšek možná nemá. Vzniká ze `sync` (`have + 1`,
  chybějící proud = 1) a jen roste: `next = max(next, h + 1)`, když protějšek prokáže `h` v `sync`,
  v `ack.have` nebo tím, že zprávu (c, o, s, h) sám poslal.
- **Co se posílá:** konverzace až po její úplné `sync`; proudy autorů z aktuálního seznamu účtu protějšku vzestupně podle (origin_device_id, stream), seq od `next` do mého `have`; ne proudy
  odmítnuté v této relaci.
- **Okno:** součet velikostí odeslaných, dosud nezodpovězených rámců `message` ≤ 262144 B. Rámec je
  zodpovězený `ack`-em téhož proudu s `received ≥ seq`.
- **Příjem dávky:** každá zpráva se zkontroluje (kap. 2, 6 a čas). `seq = have + 1` (včetně připravených
  v dávce) se připraví k zápisu; `seq ≤ have` je duplicita; `seq > have + 1` je díra a zahodí se; autor
  Poznámek mimo seznam příjemce se zahodí. Na konci dávky jeden zápis, pak za každý dotčený proud jeden
  `ack`: `received` = nejvyšší seq z dávky, `have` = have po zápisu.
- **Odmítnutý proud:** `ack` s `have < received` znamená, že protějšek zprávu neuložil. Odesílatel
  proud v této relaci dál neposílá a nevrací se; příští relace začne novou `sync` (s rostoucí prodlevou,
  kap. 8).
- **Co protějšek tvrdí, se ořízne:** `ack.have`, `sync.have` i seq poslané zprávy zvednou kurzor a
  `peerHave` nejvýš na to, co sám mám, a jen u proudů, které mám (cizí proudy se nepamatují). `ack` proudu,
  který nemám, se ignoruje. Doručení (`message_delivered`) proto nikdy nepředběhne skutečně napsané zprávy.
- **Můj aktuální proud píšu jen já:** zpráva od protějšku s `origin_device_id` = já a `stream` = můj
  aktuální proud se neuloží (`ack` s `have < received`) a znamená „protějšek je dál“ – stejně jako
  `sync`, která ukáže víc, než mám (kap. 10, Obnova proudu). `ack` výměnu proudu nespouští.
- **Mez `sync`:** jedna konverzace v jedné relaci nejvýš 8192 položek `have` (128 rámců); víc = `bye
  invalid` `have_order`.
- **Zápis selhal:** nezapsané zprávy se vrátí z paměti, `ack` za ně nejde a relace končí `bye storage`.
- **Živě:** nová zpráva v úložišti (moje nebo přijatá od jiného zařízení) jde všem otevřeným relacím,
  jejichž kurzor je pod ní.
- **Čas:** zpráva se `seq ≥ 2`, jejíž `sent_at_ms` je menší než u `seq − 1` téhož proudu, je chyba
  `time_order`. Odesílatel bere `sent_at_ms = max(hodiny, sent_at_ms předchozí zprávy proudu)`. Je-li
  poslední vlastní zpráva víc než 24 h v budoucnosti (hodiny šly špatně), odesílatel nejdřív vylosuje
  nový proud. Budoucí čas od protějšku se týká jen jeho vlastního proudu a mých zpráv se nedotkne.

## 5. Stav relace

```
otevřeno: pošle hello (vypnutý chat: místo hello bye disabled)
AwaitHello (mez 10 s)
  hello v pořádku                  -> Open: pošle presence (je-li vidět) a sync
  bye od protějšku                 -> Closed
  jiný rámec                       -> bye invalid (hello_missing)
  device_id nesedí                 -> bye invalid (hello_identity)
  bez společné verze               -> bye version_incompatible
  10 s bez hello                   -> bye timeout
Open
  bye od protějšku                 -> Closed (by_peer)
  chyba rámce                      -> bye invalid
  přes vědro rámců                 -> bye limit
  zápis selhal                     -> bye storage
  nejstarší nezodpovězená zpráva > 60 s -> bye timeout
  nečinnost 120 s                  -> bye idle
  konec relace bez bye             -> Closed (network)
```

**Nečinnost:** 120 s nepřišel ani neodešel rámec, okno je prázdné, není co poslat, fronta výstupu je
prázdná a žádná strana nemá `typing` aktivní. **Dvě relace se stejným zařízením** (obě strany vytočily
zároveň): zůstane ta, jejíž volající má bajtově menší `device_id`; druhou ukončí `bye duplicate`.

## 6. Text, poznámka

- **Odeslání:** platné UTF-8; `\r\n` a samotné `\r` se změní na `\n`; zakázané jsou U+0000–U+001F
  kromě `\t` a `\n`, a U+007F; délka po úpravě 1–8192 B. Jinak se text nemění (žádné NFC ani ořez).
- **Poznámka přítomnosti:** platné UTF-8, zakázané všechny U+0000–U+001F a U+007F, 0–128 B, bez úprav.
- **Příjem:** stejná kontrola znaků jako u odesílatele; porušení = chyba `text`. Příjemce nic neopravuje.
- Znaky směru textu (U+202A–U+202E, U+2066–U+2069) jsou dovolené; bezpečné zobrazení je věc aplikace.

## 7. Přítomnost a „píše…“

- Změna přítomnosti jde hned všem otevřeným relacím. K online zařízení bez relace se kvůli přítomnosti
  vytáčí nejvýš jednou za 60 s. Viditelnost `hidden` od té chvíle nic neposílá. Protějšek drží poslední
  stav do konce relace, pak „nevíme“.
- „Píše…“: `active = true` nejvýš jednou za 3000 ms; `false` hned, ale jen po předchozím `true`; když
  aplikace 5000 ms neobnoví, pošle se `false` samo. Příjemce bez obnovení do 6000 ms hlásí `false`.
  Posílá se jen otevřeným relacím, kvůli „píše“ se nevytáčí. Okno navíc „píše“ zruší, když relace
  s protějškem skončí, a nejpozději po 10 s bez obnovení.

## 8. Chyby a meze

| Situace | Reakce | Log |
|---|---|---|
| délka rámce 0 nebo > 16384 | `bye invalid` | `chat_frame_refused` `frame_length` |
| CBOR nejde přísně dekódovat | `bye invalid` | `decode` |
| neznámý `type` | `bye invalid` | `unknown_type` |
| klíč chybí nebo přebývá, špatný typ, hodnota mimo mez, `protocol_versions` ne ostře vzestupně, `received = 0` | `bye invalid` | `field` |
| zakázaný znak v `text` nebo `note` | `bye invalid` | `text` |
| `have` ne ostře vzestupně nebo > 64 položek | `bye invalid` | `have_order` |
| konverzace není sdílená | `bye invalid` | `not_member` |
| `kind` nesedí s id | `bye invalid` | `conversation_kind` |
| autor v `self` není v seznamu příjemce | neuloží, `ack` s `have < received`, relace běží | – |
| první rámec není `hello` ani `bye` / druhé `hello` / `device_id ≠` ověřený protějšek | `bye invalid` | `hello_missing` / `hello_repeated` / `hello_identity` |
| žádná společná verze | `bye version_incompatible` | `version` |
| druhá úplná `sync` téže konverzace | `bye invalid` | `sync_repeated` |
| `sent_at_ms` klesá v proudu | `bye invalid` | `time_order` |
| vědro rámců: 400 naráz, doplňuje se 100 za sekundu | `bye limit` | `rate` |
| kvóta autora v konverzaci (128 proudů, 16 MiB textu, 65536 zpráv) nebo úložiště (256 MiB textu, 524288 zpráv) | neuloží, `bye storage` | `chat_store_failed` `quota` |
| zpráva do mého aktuálního proudu | neuloží, `ack` s `have < received`, nový vlastní proud (nejvýš 1× za hodinu), relace běží | – |
| `sync` jedné konverzace nad 8192 položek | `bye invalid` | `have_order` |
| duplicita, díra | neuloží, `ack` s aktuálním `have`, relace běží | – |
| zápis selhal | vrátit z paměti, bez `ack`, `bye storage` | `chat_store_failed` `io` |
| nejstarší nezodpovězená zpráva > 60 s | `bye timeout` | `chat_session_closed` `timeout` |
| chat vypnutý (příchozí relace) | místo `hello` pošle `bye disabled` | `chat_session_closed` `disabled` |
| příchozí relace nad 16 naráz, třetí souběžná s týmž zařízením, nebo služba nestartovala | relace se odmítne | `chat_session_refused` |
| protějšek není v seznamu, nebo je to toto zařízení | `bye invalid` | `not_member` |

**Prodleva dalšího odchozího pokusu k zařízení P** (jen z výsledku vlastního pokusu a z `bye`):
nedostupné, síť, vypršení nebo konec bez `bye` 5 s, pak dvojnásobek až 300 s; `Busy` 5 s; relay
odmítl (`not_allowed`, …) 60 min; `bye disabled` 15 min; `bye storage` 5 min; `bye invalid`, `limit`,
`version_incompatible` 60 min; `idle`, `duplicate`, `shutdown` prodlevu nezakládají. Skončila-li ale
relace (i mou nečinností), když protějšek v ní odmítl proud nebo pro něj stále něco mám, další pokus
čeká jako u sítě (5 s, dvojnásobek až 300 s) – jinak by se vytáčelo hned znovu. Relace bez zbytku
prodlevu vynuluje; otevření relace samo ne. Vše se vynuluje, když P přejde offline → online.

## 9. JSON tvar rámce (C API, Python, vektory)

Objekt se stejnými klíči jako CBOR. Bajty jsou hex malými písmeny (`conversation_id`,
`origin_device_id`, `stream`, `device_id`), čísla JSON čísla (všechna ≤ 2⁵³−1), `have` u `sync` pole
objektů. Příklad: `{"type":"bye","reason":"idle"}` ↔ rámec `0016a264747970656362796566726561736f6e6469646c65`.

## 10. Úložiště historie (formát 1)

```
<profil>/apchat.store.lock                   zámek: složku má otevřenou jediná služba (i v jednom procesu)
<profil>/apchat.store/                       jen pro uživatele (POSIX 0700)
  key                                       32 náhodných bajtů (hlavní klíč chatu)
  state                                     šifrovaný stav
  <conversation_id, 32 hex>/00000001.seg …  šifrované segmenty
<profil>/apchat.store.broken-<UTC YYYYMMDDTHHMMSSZ>/   odložená poškozená složka; knihovna ji nemaže
```

- **Vznik:** složka nevzniká, dokud uživatel chat nezapne. Vypnutí jen zapíše stav; historie zůstane.
- **Klíče:** `key` se zapisuje jen pro uživatele a atomicky. Klíč konverzace =
  `HKDF-SHA256(salt prázdná, key, "apchat-store/1" ‖ 0x00 ‖ conversation_id, 32)`; klíč stavu =
  info `"apchat-state/1"`.
- **Segment:** `"APCH" ‖ 0x01 ‖ číslo (4 B BE) ‖ nonce (12 B) ‖ AES-256-GCM(klíč konverzace, nonce, aad, CBOR)`,
  `aad = "apchat-segment/1" ‖ 0x00 ‖ conversation_id ‖ číslo`. CBOR je pole záznamů
  `{"record":"message","origin_device_id","stream","seq","sent_at_ms","received_at_ms","arrival","text"}`.
  Segment má nejvýš 64 záznamů a 64 KiB textu (starší větší segmenty se čtou dál); plný se už
  nepřepisuje. Zápis celého souboru je atomický; dávka zapíše jen poslední, neúplný segment.
- **Stav:** `"APCS" ‖ 0x01 ‖ nonce ‖ AES-256-GCM(klíč stavu, nonce, "apchat-state/1", CBOR)`; CBOR nese
  vlastní proud, nastavení (`enabled`, `visibility`, `state`, `note`, `changed_at`), konverzace, přečtení
  a co mají protějšky. Co mají protějšky se zapisuje nejvýš jednou za sekundu – ztráta znamená jen
  opakované poslání duplicit.
- **Pořadí zápisu:** paměť nikdy netvrdí víc, než je na disku; `ack` jde až po zápisu. Segmenty se
  zapisují vzestupně, takže pád uprostřed nechá předponu každého proudu bez děr.
- **Poškození:** chybná značka AEAD, chybný formát, nesouvislé seq nebo chybějící `key` / `state` při
  existujících datech = složka se přejmenuje na `apchat.store.broken-…` a založí se nová (nový klíč, nový
  proud; nastavení se převezme, šlo-li přečíst). Historie se pak stáhne z ostatních zařízení.
  Soubor nad mez (`state` 64 MiB, segment) je poškození, ne `Io`. Složky, které nejsou konverzací
  ve stavu (cizí jméno nebo zbytek smazané konverzace), se ignorují a poškozením nejsou. `Io` (i chyba
  zjištění, zda soubor existuje) a novější `format_version` jsou fatální: složka zůstane a chat je
  nedostupný.
- **Smazání konverzace** (`deleteConversation`, `apssh chat-delete`): stav přestane konverzaci znát
  (atomický zápis), pak se smaže její složka; uvolní se kvóty. Hned potom se vylosuje nový vlastní proud
  (bez meze jednou za hodinu): vlastní zprávy z dosavadního proudu se tak vrátí jako obyčejná historie
  už v první relaci, i když je protějšek pošle se `sync` v jedné dávce (kap. 4). Konverzace s aktuálním protějškem nebo
  Poznámky se hned založí znovu prázdné a zprávy autorů z aktuálního seznamu se při příští `sync` vrátí
  z ostatních zařízení; zprávy odvolaných zařízení už ne.
- **Obnova proudu:** nové úložiště vylosuje nový proud. Když protějšek ukáže, že od mého aktuálního proudu
  má víc, než mám já (vrácená stará záloha), vylosuje se hned nový proud. Zálohu `apchat.store` proto
  nevracet – smazat ji a nechat historii stáhnout.
- **Co šifra chrání:** zkopírovanou nebo zálohovanou složku bez souboru `key`. Proti programu pod stejným
  účtem nechrání.

## 11. Bezpečnost

- Relay dovolí `connect` aplikace `chat` jen na zařízení v účtu volajícího; na roli `client` jen tehdy,
  když to aplikace dovolí (`Device::Options::client_role_applications`, apchat `{"chat"}`, apssh nic);
  ap obal ověří protějšek proti podepsanému seznamu. Služba navíc ověří, že protějšek
  je v seznamu a není to toto zařízení; `hello` ověří `device_id`.
- Každý rámec projde přísným dekodérem, přesnou sadou klíčů a mezemi; porušení relaci ukončí.
- Do logu jdou jen události apchat (`apchat/include/apchat/chat_log.h`, kanál `apchat`, `chat_*`): id zařízení, počty, výčty – nikdy text zprávy, poznámka ani `conversation_id`.
- apchat nikdy nespouští text zprávy ani neotvírá odkaz; vzdálený přístup (SSH) v apchat vůbec není.
- Odvolané zařízení obal neověří; jeho zprávy se dál nešíří. Svou kopii historie si nechá.

## 12. Verze 2 – návrh: odvolání zprávy a řetěz (neimplementováno)

Cíl: zprávu lze vzít zpět, dokud není u příjemce uložená; od uložení a potvrzení je **nezměnitelná
a podepsaná** (autentická, v řetězu). Mění tvar rámců, proto jde o **verzi protokolu 2** vyjednanou
v `hello` (verze 1 zůstane, kap. 2 a 3 se nemění).

**Stavy zprávy u autora:** `queued` (nikdo ji nemá) → `sent` (odeslaná, žádné zařízení příjemce
nepotvrdilo zápis) → `sealed` (kumulativní `ack` příjemce pokrývá její `seq`, tedy aspoň jedno zařízení
příjemce ji **zapsalo na disk**). Hranicí je tedy už dnešní pravidlo „`ack` až po zápisu“ (kap. 4).

**Odvolání** (jen před `sealed`):
- `queued`: smazat lokálně, nikomu se neposlala. Číslo `seq` se přidělí až při prvním odeslání.
- `sent`: rámec `retract {conversation_id, origin_device_id, stream, seq}`. **Rozhoduje příjemce**:
  nezapsal-li zprávu, zahodí ji a potvrdí `ack` s příznakem `retracted`; zapsal-li ji, odpoví `ack`
  s `have ≥ seq` a odvolání **odmítne** (zpráva je `sealed`). Závod „`ack` letí proti `retract`“ tak
  končí vždy konzistentně: kdo zprávu zapsal, ten ji drží, a autor se to dozví.
- Díra v `seq` nesmí vzniknout (kap. 1), proto odvolaná zpráva zanechá **náhrobek**: stejný `seq`,
  bez textu, s příznakem `retracted`; ostatním zařízením se předává náhrobek, text nikdy.

**Řetěz (jen `sealed`):** autor při `sealed` vytvoří záznam
`entry = {seq, prev = hash předchozího záznamu téhož proudu, msg = SHA-256(kanonické CBOR zprávy
nebo náhrobku), sig = podpis podpisovým klíčem zařízení autora přes (conversation_id, origin,
stream, seq, prev, msg)}` a pošle ho v rámci `seal`. Příjemci ho ověří proti podepsanému seznamu zařízení
(podpisový klíč je v něm) a uloží vedle zprávy. Pořadí podepsání je vždy podle `seq`, protože `ack`
je kumulativní.
- **Proč podpis až při `sealed`:** podepsaná zpráva je dokazatelná třetí osobě. Podpis při odeslání
  by z odvolání udělal jen zdvořilou žádost, protože důkaz, že zpráva existovala, by zůstal.
  Odvolatelná zpráva proto před `sealed` podpis nemá a je autentická jen uvnitř relace.
- **Co řetěz zaručí:** zprávu autenticky napsalo dané zařízení i když ji doručilo jiné zařízení;
  vynechání, přeházení nebo přepsání uložené zprávy se pozná; rozdvojení proudu se pozná porovnáním
  koncového `prev` při `sync` (pole `head` v `have`).
- **Co nezaručí:** čas (`sent_at_ms` píše autor), odříznutí konce (pozná se jen z toho, že protějšek
  má víc), pořadí napříč autory. Volitelně zpráva nese i hashe posledních viděných zpráv ostatních
  autorů (`seen`), což dokáže „napsal jsem to po té zprávě“.
- **Zprávy `queued` a `sent` a zprávy bez `seal`** UI označí jako nepotvrzené; příjemce, který zprávu
  dostal, ale `seal` ještě ne, ji zobrazí normálně a řetěz doplní později.
- **Mazání a kvóty:** řetěz proudu po smazání konverzace začíná znovu (nový vlastní proud, kap. 10);
  `head` předchozího proudu se tím neporuší, protože proud je jiný.
- **Odvolané zařízení:** ověření podpisu starého zařízení potřebuje historii seznamů zařízení
  (verze seznamu v `entry`).
- **Cena:** ~100 B na zprávu (hash 32 + podpis 64) a jeden `seal` rámec na dávku. Nové pole znamená novou
  verzi rámců a nové zlaté vektory.

**Otevřené otázky pro majitele:**
1. **Popiratelnost.** Podpis zprávy ji dokazuje třetí osobě. Pro Poznámky (jen vlastní zařízení)
   je to bez významu, mezi kontakty jde o povahu produktu. Varianta: řetěz podepsaný jen v rámci účtu,
   mezi kontakty autentizace sdíleným klíčem (zpráva je pro druhou stranu autentická, ale nedokazatelná).
2. **Kdy je `sealed` u více zařízení příjemce:** po prvním zapsání na kterémkoli zařízení (navrženo,
   jednoduché), nebo až po všech. Při prvním je odvolání zamítnuto všem, protože zprávu už někdo drží.
3. **Odvolání nesmí smazat text, který příjemce už viděl** (zápis na disk je hranice, ne zobrazení).
   Je potřeba rozhodnout, zda UI příjemce ukáže „odvolaná“ i u zprávy, kterou jeho zařízení ještě
   nezapsalo, ale okno už ukázalo.

## 13. Verze 2 – návrh: dvě potvrzení, doručení a přečtení (neimplementováno)

**Doručeno** (zařízení) a **přečteno** (člověk) jsou dvě různá potvrzení. Doručení neříká, že zprávu
viděl člověk; zařízení, které ji uložilo, může selhat dřív, než ji předá sourozencům.

- **Doručeno kontaktu** = první `ack` (po zápisu na disk, kap. 4) od **kteréhokoli** zařízení kontaktu.
  Odesílatel nesleduje stav po zařízeních (žádné „n z m“): stavy jsou `čeká` → `uloženo u mě` →
  `doručeno` → `přečteno`. Zpráva je tím také `sealed` (kap. 12). Odesílatel dál obslouží každé zařízení
  kontaktu, které se připojí (`sync` je idempotentní), takže zařízení, které potvrzení nedostalo,
  zprávu doplní.
- **Přeposlání v rámci účtu příjemce:** přijímající zařízení předá zprávu ostatním zařízením svého
  účtu. Tím se rozšiřuje pravidlo z kap. 1 („autor musí patřit k účtu protějšku relace“): mezi dvěma
  zařízeními téhož účtu smí jít i zprávy autora z účtu kontaktu. Sourozenec ověří autora **podpisem
  z řetězu** (kap. 12), nikoli důvěrou v přeposílající zařízení; zprávy bez `seal` zobrazí jako
  nepotvrzené, dokud `seal` nedorazí.
- **Přečteno** potvrzuje **jen uživatel výslovným úkonem** jedním tlačítkem: s textem ve vstupním poli
  zprávu **odešle** (a tím potvrdí čtení), s prázdným polem a nepřečtenou zprávou od kontaktu
  **pošle potvrzení o přečtení**; bez nepřečtené zprávy je neaktivní a ukáže důvod. Nikdy
  automaticky při zobrazení a ne klávesou Enter v prázdném poli (jen kliknutím na tlačítko).
  Název tlačítka: s textem **Send / Odeslat**, s prázdným polem **Got it / Mám to** (s ikonou zaškrtnutí),
  bez nepřečtené zprávy neaktivní s důvodem „No unread message / Žádná nepřečtená zpráva“. Je to **kumulativní kurzor** `(origin_device_id, stream,
  seq)` na proud; nelze ho vzít zpět.
  - **Odpověď** potvrzuje čtení sama: zpráva v řetězu nese `seen` (hashe posledních viděných zpráv,
    kap. 12), z něhož odesílatel čtení odvodí. Nový rámec netřeba.
  - **Tlačítko s prázdným polem** pošle rámec `read {conversation_id, origin_device_id, stream, seq}` (nový typ,
    proto verze 2).
  - **Mezi mými zařízeními** se čtení synchronizuje (stav „přečtení“ je už v úložišti): přečteno na
    jednom zařízení znamená přečteno na všech.
  - **Soukromí:** nastavení „neposílat potvrzení o přečtení“ je tlačítko s prázdným polem neaktivní a odpověď nenese `seen`
    ke konverzaci. Odesílatel pak vidí nejvýš `doručeno`.
- **Okno rizika:** zařízení potvrdí zprávu a zahyne dřív, než ji předá sourozencům. Odesílatel má
  `doručeno`, ale `přečteno` až po úkonu člověka; zařízení, které zprávu nemá, ji dostane při
  připojení k odesílateli, nebo až se vrátí sourozenec.
- **Otevřené:** (a) zda jde odesílatel k jednomu zařízení kontaktu, nebo ke všem online (stav se
  neliší); (b) zda zpráva `seen`/`read` do konverzace s jednou osobou nese i čas čtení (návrh: ne,
  jen kurzor).
