# apchat – rozhraní (C++, C, Python, program)

apchat je **chat nad protokolem ap**: samostatná aplikace vedle apssh (SSH nad protokolem ap).
Z knihovny ithaca-lib používá jen protokol (zařízení, relace, apssh obal) a webovou vrstvu
`apssh_local_web`; **nelinkuje nic z SSH** (`apssh_ssh`, `apssh_access`, libssh) ani stránku apssh
(`apssh_local_ui`) – ty jsou v aplikaci apssh (složka `apssh/`), knihovna je nemá.
Formát na drátě a úložiště: [`protocol.md`](protocol.md). Kontakty mezi účty: návrh [`contacts.md`](contacts.md)
(zatím ne).

## 1. Stavba

```
cmake -S apchat -B build-apchat -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-apchat && ctest --test-dir build-apchat
```

| cíl | co to je |
|---|---|
| `apchat_core` (statická) | `src/chat_frames.cpp`, `chat_store.cpp`, `chat_peer.cpp`, `chat_service.cpp`, `chat_log.cpp`; hlavičky `include/apchat/` |
| `apchat_shared` → `apchat.dll` / `libapchat.so` | celé C API protokolu `apssh_*` (objektová knihovna `ithaca_apssh_c`; funkce vzdáleného přístupu `apssh_access_*` v ní nejsou – jsou jen v knihovně `apssh` aplikace apssh) a `apchat_*` (`src/apchat_c.cpp`) |
| `apchat` (program) | `app/main.cpp`, `app/chat_backend.cpp`, stránka `ui/` vložená při překladu (`ApsshLocalUiAssets.cmake`, `NAMESPACE apchat::ui`) |
| testy | `test_apchat_*` (doctest), `test_apchat_fixture_generated`, `test_apchat_python` (12 testů: chat nad C API a program proti testovacímu relay) |

Knihovna se přidá jako podprojekt s `EXCLUDE_FROM_ALL` (staví se jen to, co apchat použije).
Z knihovny apchat potřebuje jen veřejné rozhraní: `device::Device` (s volbou
`client_role_applications`), `local_ui::LocalUi` + `UiBackend`, `apssh_c_extension.h` pro C API;
vnitřní části C API knihovny (`c_api_support.h`, `json_values.h`) nepoužívá – má vlastní čtení JSON
(`src/json_reader.h`).

## 2. C++ (`namespace apchat`)

| hlavička | obsah |
|---|---|
| `chat_frames.h` | typy (`ConversationId` 16 B, `DeviceId` 32 B, `StreamId` 8 B), rámce, `encodeFrame` / `decodeFrame` / `FrameReader`, `selfConversationId(user_id)`, `contactConversationId(a, b)`, `ConversationKind {Self, Contact}`, kontrola textu, meze, `kApplication = "chat"` |
| `chat_store.h` | šifrované úložiště `<profil>/apchat.store` (zámek `apchat.store.lock`), segmenty, stav, kvóty |
| `chat_peer.h` | automat jedné relace bez I/O; `PeerContext` (`account_devices`, `self_user_id`, `contact_devices`) – autor zprávy jen z účtu protějšku |
| `chat_service.h` | `ChatService::open(device, Options)` – relace `chat`, historie, přítomnost, události; `Options::client_role_only = true` (vytáčí a ukazuje jen zařízení s rolí `client`; zařízení, které na vytočení chatu dvakrát po sobě neodpoví – např. apssh s rolí `client` – hodinu vynechá, viz `protocol.md` kap. 1) |
| `chat_log.h` | vlastní log apchat: kanál `apchat`, události `chat_session_opened/closed/refused`, `chat_frame_refused`, `chat_store_failed`, `chat_peer_not_chat` (protějšek na vytočení chatu dvakrát po sobě neodpověděl); nikdy text zprávy ani poznámka |

Konverzace patří **lidem (účtům)**: `self` = Poznámky přes všechna moje zařízení, `contact` = dva
účty (připraveno, bez kontaktů nevzniká). `ConversationInfo::peer_user_id`, `PeerInfo::user_id`.

## 3. C API (`include/apchat/apchat_c.h`, `APCHAT_API_VERSION 10000`)

Stejná pravidla jako `apssh_c.h` (návratové kódy `APSSH_*`, `apssh_buffer`, `apssh_last_error`).
Objekt `apchat_service` nad `apssh_device`; `apssh_device_free` ho nejdřív zavře
(`c_extension::DeviceLink::closers`), uvolnit ho je pak stále třeba `apchat_free`.

`apchat_api_version`, `apchat_open`, `apchat_free`, `apchat_start`, `apchat_close`, `apchat_settings`,
`apchat_set_enabled`, `apchat_set_visibility`, `apchat_set_presence`, `apchat_accept`, `apchat_wake`,
`apchat_handle_device_event`, `apchat_conversations` (`peer_user_id`), `apchat_history`, `apchat_send`,
`apchat_mark_read`, `apchat_delete_conversation`, `apchat_set_typing`, `apchat_peers` (`user_id`),
`apchat_wait_events`, `apchat_conversation_id(kind "self"|"contact", user_id, other_user_id)`,
`apchat_frame_encode`, `apchat_frame_decode`.

## 4. Python (`apchat/python/apchat`)

```python
import apchat            # PŘED apssh: nastaví APSSH_LIBRARY na knihovnu apchat (jedna knihovna pro oba balíčky)
import apssh

device = apchat.open_device("C:/profily/a")         # apssh.Device(..., client_role_applications=["chat"])
chat = apchat.ChatService(device)
chat.on("message_added", lambda event: print(event.text))   # háčky; text jen jako data
chat.start_hooks(); chat.start()
notes = apchat.conversation_id_self(device.status().user_id)
chat.send(notes, "ahoj")
```

Knihovna: `APCHAT_LIBRARY` (jinak složka balíčku nebo `build*apchat*/` vedle repozitáře), hlavička
`APCHAT_HEADER`. Háčky a `run_chat` jako dřív (`EVENT_NAMES`); text zpráv se nikdy nespouští.

## 5. Program `apchat`

```
apchat [--profile <složka>] [--relay <jméno>] [--name <jméno>] [--lang en|cs] [příkaz]
  window [--port N] [--no-browser] [--no-connect]   okno v prohlížeči (výchozí bez příkazu)
  status | register <e-mail> | device-add <e-mail> | approve | devices
  chat [on | off] | chat notes [-- <text>] | history notes [--limit N]
```

- **Vlastní profil:** `--profile`, jinak `<ITHACA_CONFIG_DIR>/apchat`, jinak
  `<místní složka konfigurace>/.ithaca-config/apchat`. Profil apssh je o úroveň výš a má jiný zámek –
  apchat a apssh běží vedle sebe (ověřeno testem `test_page_protection_and_own_default_profile`).
  Okno bere port, který vybere systém (`--port 0`), takže se s `apssh gui` nepotká.
- **Role `client`:** nový profil ji dostane hned; zařízení přijímá jen relace `chat` (a pomocné
  `direct`), ostatní odmítne. Starší profil s jinou rolí program jen upozorní.
- **Okno:** `LocalUi` z `apssh_local_web` (127.0.0.1, Host, Origin, token ve fragmentu, CSP) nad
  `ChatBackend` (`app/chat_backend.h`): snímek (`device`, `devices`, `requests`, `chat`,
  `conversations`, `notes_id`, `typing`, `revision`, `problem`) a akce `settings`, `connect`,
  `register`, `register/code`, `register/cancel`, `device-add`, `device-add/code`,
  `device-add/confirm`, `device-add/cancel`, `approve`, `reject`, `chat/enable`, `chat/presence`,
  `chat/visibility`, `chat/send`, `chat/history`, `chat/read`, `chat/typing`.
  Rozložení: lidé vlevo (zatím „Já (Poznámky)“), záložky konverzací vpravo, zařízení v detailu
  člověka, žádosti o přidání zařízení ke schválení v seznamu; úzké okno = jeden sloupec; tmavý vzhled
  podle systému. Text od jiných zařízení jen jako text (`textContent`, `<bdi dir="auto">`).
- Texty programu anglicky, česky volbou `--lang cs` (nebo nastavením profilu).
