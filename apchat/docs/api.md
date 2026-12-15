# `ithaca::apssh_chat` – chat mezi zařízeními účtu (komponenta `apssh_chat`)

Cíl CMake `ithaca::apssh_chat` (statická knihovna), jmenný prostor `ithaca::apssh::chat`. Staví se
s volbou `ITHACA_LIB_WITH_APSSH=ON`. Vrstva L7 (aplikace nad fasádou [`apssh_device`](apssh_device.md)).
Závazný formát rámců a úložiště: [`apssh-chat.md`](../protocols/apssh-chat.md).

## Účel

Krátké textové zprávy mezi zařízeními jednoho účtu – **Poznámky** (všechna má zařízení) a konverzace
dvou zařízení – s historií na disku, doručením až po zápisu u protějšku, přítomností a „píše…“.
Zprávy jdou relací aplikace `chat` (apssh obal, relay vidí jen velikosti a časy); zařízení, která
nejsou online současně, se doplní přes kterékoli jiné zařízení účtu (Poznámky) při příští relaci.

Etapa 1 (tato komponenta): knihovna, C API 1.5.0, Python s háčky, příkazy programu `apssh` a stav
chatu v `apssh gui`. Stránka chatu v `gui` a kontakty mimo účet jsou další etapy.

## Závislosti

- Veřejně `core`, `crypto`, `apssh_secure`, `apssh_control`, `apssh_device`; soukromě `apssh_codec`
  (CBOR, UTF-8), `apssh_events` (log), `io` (soukromé soubory).
- Připojení: `target_link_libraries(muj-cil PRIVATE ithaca::apssh_chat)`.

## Vlákna a real-time

- `ChatService` má **jedno vlákno plánovače** (vytáčení, časovače, zápis stavu) a **jedno vlákno na
  relaci** (nejvýš 16). Všechny veřejné metody smí volat libovolné vlákno; stav chrání jeden zámek.
- `waitEvents` smí volat jen jeden čtenář. `close()` (i destruktor) pošle `bye shutdown`, počká na
  vlákna a zapíše stav. Probíhající odchozí `connectTo` může `close()` zdržet až o `connect_timeout_ms`.
- `ChatPeer`, `ChatStore` a kodek rámců jsou bez I/O vláken (sans-I/O, krom souborů úložiště).
- **Nic není `RT-SAFE`.**

## Hlavičky

| Hlavička | Obsah |
|---|---|
| `ithaca/apssh/chat/chat_frames.h` | typy (`ConversationId`, `DeviceId`, `StreamId`), rámce, `encodeFrame` / `decodeFrame` / `FrameReader`, `selfConversationId`, `deviceConversationId`, kontrola textu, meze (`kMaxTextBytes` …), `kApplication = "chat"` |
| `ithaca/apssh/chat/chat_store.h` | `ChatStore`: šifrované úložiště (`open`, `openMemory`, `append` / `commit`, `history`, `have`, přečtení, stav protějšků, odložení poškozené složky) |
| `ithaca/apssh/chat/chat_peer.h` | `ChatPeer`: automat jedné relace (hello, sync, okno, ack, přítomnost, píše, bye) bez vláken |
| `ithaca/apssh/chat/chat_service.h` | `ChatService`: služba nad `Device`, události, nastavení |

## `ChatService`

| Metoda | Co dělá |
|---|---|
| `open(device, options)` | otevře úložiště `<profil>/apssh.chat`, pokud existuje (jinak nic nezakládá); poškozená složka se odloží stranou a ohlásí událostí `StorageFailed`. Jednu složku smí mít otevřenou jediná služba (zámek `<profil>/apssh.chat.lock`, jinak `Busy`). `Device` musí službu přežít; destruktor zavře a počká na volání z jiných vláken |
| `start()` / `close()` | spustí plánovač / ukončí relace a vlákna |
| `settings()` | `enabled`, `store_open`, `visibility`, vlastní přítomnost |
| `setEnabled(bool)` | zapnutí založí složku (`Io` při chybě); vypnutí pošle `bye disabled` všem relacím |
| `setVisibility(Hidden / Devices)`, `setPresence(state, note)` | přítomnost a její viditelnost pro ostatní zařízení |
| `handleDeviceEvent(event)` | **aplikace volá jako první** pro každou událost `Device::waitEvents`; `true` = událost patřila chatu (příchozí relace `chat`, selhání `connect` s `application == "chat"`; selhání `connect` jiné aplikace ke stejnému zařízení patří aplikaci) a dál se nezpracuje; ostatní (`connected`, `devices_changed`, …) jen probudí plánovač a vrací `false` |
| `accept(session_id)`, `wake()` | ruční přijetí relace / probuzení plánovače |
| `conversations()` | Poznámky a konverzace zařízení: členové, jméno, archivace, počet zpráv, nepřečtené, poslední zpráva |
| `history(id, limit, before)` | poslední zprávy (nejstarší první); u vlastních `delivered_to` a `recipients` |
| `send(id, text)` | uloží zprávu (kontrola textu, kap. 6 protokolu) a pošle ji otevřeným relacím; plánovač vytočí ostatní |
| `markRead(id)`, `setTyping(id, active)` | přečtení, „píše…“ |
| `deleteConversation(id)` | smaže místní kopii konverzace a uvolní kvóty; otevřené relace skončí a začnou znovu. Zprávy autorů z aktuálního seznamu se znovu stáhnou z ostatních zařízení, zprávy odvolaných ne. Chyby `NotFound`, `Io`, `InvalidArgument` |
| `peers()` | zařízení účtu: online, živá relace a cesta, přítomnost, počet nedoručených |
| `waitEvents(timeout_ms)` | `MessageAdded`, `MessageDelivered`, `PresenceChanged`, `TypingChanged`, `PeerLinkChanged`, `ConversationChanged`, `StorageFailed`, `EventsDropped`; po `close()` zbytek fronty, pak `Io` |

`Options`: `idle_close_ms` (120000), `poll_ms` (3000), `connect_timeout_ms` (30000), `retry_first_ms`
(5000), `retry_max_ms` (300000), `max_sessions` (16), `max_queued_events` (10000), `store_directory`,
`memory_store` (jen testy).

**Kdo přijímá relace chatu:** každý program, který čte `Device::waitEvents` a zůstává běžet
(`apssh listen`, interaktivní `apssh chat`, `apssh gui`), má otevřenou `ChatService` – i při vypnutém
chatu, který pak relaci přijme a odpoví `bye disabled`, takže volající nečeká.

## Chyby

| Kód | Kdy |
|---|---|
| `InvalidArgument` | špatný text nebo poznámka, neznámá nebo archivovaná konverzace, chat vypnutý, složka neexistuje |
| `Io` | zápis úložiště selhal (zpráva se neuložila), služba zavřená (`waitEvents`) |
| `Busy` | kvóta úložiště: autor v konverzaci 128 proudů / 16 MiB textu / 65536 zpráv; celé úložiště 256 MiB textu / 524288 zpráv. Místo uvolní `deleteConversation` |
| `Unsupported` | úložiště je z novější knihovny (`format_version > 1`) |

Text chyb nese cestu souboru, nikdy obsah zprávy.

## Příklad

```cpp
#include <ithaca/apssh/chat/chat_service.h>

auto chat = ithaca::apssh::chat::ChatService::open(device, {}).take();
(void)chat->setEnabled(true);
chat->start();
const auto notes = ithaca::apssh::chat::selfConversationId(device.status().user_id).value();
(void)chat->send(notes, "Ahoj");
for (;;) {
    for (const auto& event : device.waitEvents(200)) {
        if (chat->handleDeviceEvent(event)) continue;   // relace chatu a jeho connect
        // ... ostatní události aplikace
    }
    for (const auto& event : chat->waitEvents(0).value()) { /* zobrazit */ }
}
```

## Testy

| Test | Co ověřuje |
|---|---|
| `test_apssh_chat` | rámce proti zlatým vektorům a chybové případy, úložiště (zápis, návrat po chybě, odložení stranou, klíče, kvóty), automat relace (sync, okno, odmítnutý proud, nečinnost, timeout, píše), služba nad dvěma zařízeními v paměti |
| `test_apssh_chat_fixture_generated` | `generate_chat_fixture.py --check`: vektory odpovídají referenčnímu kodeku |
| `test_apssh_python` → `test_chat.py` | živá zpráva a doručení, fronta pro offline zařízení, restart, smazané úložiště, Poznámky přes třetí zařízení, vypnutý chat, přítomnost, píše, háčky, asyncio, log bez obsahu |
| `test_apssh_python` → `test_device.py` (`ProgramFlow`) | `apssh chat on/off`, doručení přes `listen`, nedoručeno = kód 5, `chat-history` (nový řádek v cizím textu je odsazený), `chat-delete` |

## Hooky

Žádné; háčky na události má balíček Pythonu (`ChatService.on`).

## Co zatím chybí

- stránka chatu v `apssh gui` (dnes jen stav a zapnutí), kontakty mimo účet, skrývání zpráv,
- historie se drží celá v paměti (proto kvóty).
