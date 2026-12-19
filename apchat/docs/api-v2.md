# API `apchat` v2 – Single-Actor jádro, C ABI v2 a izolovaná TOTP enkláva

Dokumentace aplikační vrstvy `apchat` v2: C++ Single-Actor služby `ChatServiceV2`, stabilního sdíleného C ABI v2 (`libapchat_v2`, `APCHAT_V2_API_VERSION 20000`) a fyzicky odděleného C ABI TOTP enklávy (`libapchat_totp`).

---

## 1. Architektura a izolace vrstev

Vrstvy jsou staticky vymáhány v [layers.json](layers.json) i v [CMakeLists.txt](../CMakeLists.txt) (přes `message(FATAL_ERROR ...)`):

- **`apchat_service_v2`** (`include/apchat/v2/service.h`): Single-Actor jádro vlastnící `ChatStoreV2`, `BlobStoreV2`, `ScratchpadEngine`, `GroupRosterKeeper` a 5stupňovou QoS frontu.
- **`apchat_c_v2` / `apchat_v2_shared`** (`include/apchat/v2/apchat_c_v2.h` → `libapchat_v2`): stabilní ploché C ABI pro nativní klienty (iOS Swift, Android JNI, macOS, Linux, Windows).
- **`apchat_totp_c` / `apchat_totp_shared`** (`include/apchat/totp/totp_c.h` → `libapchat_totp`): **100 % fyzicky oddělená** sdílená knihovna bez jakékoli vazby na `apchat_service_v2`, `apchat_store_v2`, `apchat_core` ani síťovou vrstvu.

---

## 2. Single-Actor `ChatServiceV2` (C++)

### Deterministické Core Worker vlákno
- Veškerý přístup k `ChatStoreV2` (šifrovaný SQLite 3 VFS), `BlobStoreV2` (48 KiB AEAD chunky), `ScratchpadEngine`, `GroupRosterKeeper`, QoS frontě, token-bucketu a EWMA ETA probíhá na **jediném deterministickém Core Worker vlákně**.
- Veřejné metody tvoří *Single Gate* nad příkazovou frontou (`std::promise`/`std::future`) – nulové datové závody a nulové deadlocky.

### 5stupňová QoS fronta (`P0..P4`), Token-Bucket a EWMA ETA
- Odchozí rámce jsou řazeny přísně podle priority `P0` (`bye`, `hello`, `call_*`) → `P1` (`ack`, `sync`, `message`) → `P2` (`presence` včetně `sleep`, `typing`, `read`) → `P3` (`blob_*` `direct <= 8 MiB`) → `P4` (`blob_*` `big > 8 MiB`).
- Priorita `P4` je řízena token-bucket rate limiterem (`big_blob_rate_bytes_per_sec`, `big_blob_burst_bytes`).
- Průběh importu/přenosu příloh počítá živé `EWMA` (`alpha = 0.25`) rychlosti a odhadované `eta_ms`.

### Bez-deadlockový událostní model (nulový polling)
- `setWakeCallback(std::function<void()>)` registruje probouzecí callback, který se při vložení nové události volá **vždy mimo všechny interní zámky** (volající tak může ihned zavolat `drainEvents()` bez rizika deadlocku).
- `drainEvents()` neblokuje; `waitEvents(int timeout_ms)` blokuje na `std::condition_variable` bez aktivního čekání.

### Mobilní životní cyklus
- `onBackground()` okamžitě volá `ChatStoreV2::onBackground()` (flush + uvolnění SQLite deskriptorů, prevence iOS `0xdead10cc`).
- `onForeground()` databázi znovu otevře.
- `onNetworkChanged()` resetuje token-bucket/přechodné stavy po přepnutí sítě.
- `onPushWake(uint32_t budget_ms)` připraví službu na časově omezené zpracování push notifikace.

### Doménové operace
- `sendText(conv_id, text)` – podepíše obálku v2 přes `DeviceKeys`, transakčně uloží do `ChatStoreV2` a zařadí do `P1`.
- `importAndSendAttachment(...)` / `importAndSendAttachmentFd(...)` – provede `media_guard` (magic-bytes allowlist se zákazem SVG, EXIF/GPS strip pro JPEG/PNG, sanitizace názvu), šifruje po 48 KiB blocích do `BlobStoreV2`, určí `direct (<= 8 MiB)` vs `big (> 8 MiB)` a podepíše obálku s deskriptorem.
- `readBlobAt(blob_id, offset, out_span)` – O(1) random-access dešifrování pro přehrávač bez plaintextu na disku.
- `historyPage`, `conversations`, `markRead`, `setMyPresence` (včetně `Sleep`), `upsertContact`, `setContactVisibility`, `defineCustomAttr`, `setContactCustomAttr`, `commitScratchpadWord`, `createGroup` (max 32 členů) a `applyGroupRoster`.

---

## 3. Stabilní C ABI v2 (`apchat_c_v2.h`)

Verze rozhraní: `#define APCHAT_V2_API_VERSION 20000`.

### Základní konvence
- Operace vracejí `int` (`AP_OK = 0`, `AP_INVALID_ARGUMENT = 1`, `AP_BUSY = 6`, …); výjimkou jsou `apchat_v2_api_version` (`uint32_t`) a uvolňovací funkce `apchat_v2_free`, `apchat_v2_blob_reader_close` a `apchat_v2_buffer_free` (`void`). Přes C ABI nikdy neprojde C++ výjimka.
- Každý vstup `(NULL, size > 0)` vrací `AP_INVALID_ARGUMENT`.
- Výstupní `ap_buffer` se uvolňuje funkcí `apchat_v2_buffer_free(ap_buffer*)`, která před `free()` vynuluje obsah přes `crypto::secureZero` (izolovaný symbol bez kolize s `ap_buffer_free` na Windows/MSVC i Unixu).
- Detail poslední chyby na vlákně vrací `apchat_v2_last_error(ap_buffer*)`.

### Přehled funkcí
| Skupina | Funkce |
|---|---|
| Životní cyklus | `apchat_v2_api_version`, `apchat_v2_buffer_free`, `apchat_v2_last_error`, `apchat_v2_open`, `apchat_v2_free`, `apchat_v2_start`, `apchat_v2_close` |
| Události | `apchat_v2_set_wake_callback`, `apchat_v2_drain_events`, `apchat_v2_wait_events` |
| Mobilní cyklus | `apchat_v2_on_foreground`, `apchat_v2_on_background`, `apchat_v2_on_network_changed`, `apchat_v2_on_push_wake` |
| Čtení / Zápis | `apchat_v2_snapshot(svc, kind, params, size, out)` (`"conversations"`, `"history"`, `"contacts"`, `"scratchpads"`, `"groups"`, `"self"`), `apchat_v2_dispatch_intent(svc, action, params, size, out)` (`"send_text"`, `"mark_read"`, `"set_presence"`, `"upsert_contact"`, `"set_contact_visibility"`, `"define_custom_attr"`, `"set_contact_custom_attr"`, `"scratchpad_commit"`, `"create_group"`) |
| Přílohy (FD) | `apchat_v2_blob_import_fd` (streamuje po 48 KiB blocích přímo z FD bez načtení velkého souboru do RAM), `apchat_v2_blob_reader_open`, `apchat_v2_blob_reader_read_at`, `apchat_v2_blob_reader_close` |

---

## 4. Fyzicky oddělené C ABI pro TOTP enklávu (`totp_c.h`)

Knihovna `apchat_totp_shared` (`libapchat_totp.dylib` / `libapchat_totp.so` / `apchat_totp.dll`) má vlastní verzi `APCHAT_TOTP_API_VERSION 20000` a exportuje pouze symboly `apchat_totp_*`:

- `apchat_totp_api_version()` (vrací `uint32_t`, aktuálně `20000`)
- `apchat_totp_open(vault_path, kdf_iterations, &vault)` (`kdf_iterations == 0` použije produkčních 600 000 PBKDF2-HMAC-SHA256 iterací)
- `apchat_totp_free(vault)` (před uvolněním volá `lock()`)
- `apchat_totp_create_pin(vault, pin, pin_len)`
- `apchat_totp_unlock_pin(vault, pin, pin_len, now_ms)` (s exponenciálním backoffem)
- `apchat_totp_lock(vault)` (okamžitě nuluje všechny seedy a master klíč v RAM)
- `apchat_totp_is_unlocked(vault, &out_unlocked)`
- `apchat_totp_add_uri(vault, otpauth_uri, uri_len, out_entry_json)`
- `apchat_totp_remove_entry(vault, entry_id_hex)`
- `apchat_totp_list_codes(vault, now_sec, out_json)` (v zamčeném stavu vrací `AP_VERIFICATION_FAILED`)
- `apchat_totp_buffer_free(buf)` (nuluje výstup přes `crypto::secureZero` a uvolní paměť)
- `apchat_totp_last_error(out_text)`

---

## 5. Sans-I/O moduly `CallModule` (`call.1`) a `ReminderEngine` (`reminder.1`)

Oba moduly jsou součástí `apchat_modules` (100 % sans-I/O, bez jakéhokoli napojení na `apchat_totp`):

### `CallEngine` (`include/apchat/v2/call.h`)
- **Stavový automat:** `Idle`, `OutgoingRinging`, `IncomingRinging`, `Connecting`, `Active`, `Ended` (`startOutgoingCall`, `acceptIncomingCall`, `declineIncomingCall`, `markConnected`, `changeMode`, `hangup`, `resetToIdle`, `onRemoteSignal`).
- **0-RTT klíče a hygiena:** z `local_salt` + `remote_salt` (32 B) a `call_id` (16 B) odvozuje přes `HKDF-SHA256` oddělené směrové klíče (`mediaKeyTx()`, `mediaKeyRx()`); při ukončení hovoru nebo destrukci jsou `media_salt` i klíče okamžitě vynulovány přes `crypto::secureZero`.
- **Audio profily a porty:** `AudioProfile::VoiceOpus`, `AudioProfile::MusicOpusHq`, `AudioProfile::MusicPcm48k`; platform-agnostic porty `AudioCodecPort`, `VideoCodecPort`, `PlatformCallPort` (CallKit / Android Telecom) a vestavěný bezztrátový `PcmPassThroughCodec` (48 kHz 16-bit LE PCM mono/stereo, 5–10 ms rámce).
- **EWMA `BandwidthEstimator`:** sleduje EWMA throughput, RTT a ztrátovost; s 3s hysterezí pro upgrade a okamžitým downgradem při `loss_pct > 5 %` nebo poklesu pásma vrací `CallMediaDecision` (v hudebním režimu s absolutní prioritou audia před videem a automatickým fallbackem na `MusicOpusHq` s upozorněním při pásmu `< 850 kbps` mono / `< 1650 kbps` stereo).
- **Video NAL paketizace:** `NalPacketizer::fragment()` (datagramy `<= 1160 B`) a `NalReassembler::onDatagram()` s detekcí ztráty paketu a automatickým `VideoCodecPort::requestKeyframe()` (PLI).

### `ReminderEngine` (`include/apchat/v2/reminder.h`)
- **Opakování `Po–Ne`:** `repeat_weekdays_mask` (`0..0x7F`, bity `0..6` = `Po..Ne`, `0` = jednorázový budík) v `ReminderPayload` i `ReminderRecord` (`Reminder`), plus pomocná funkce `nextRepeatFireAtMs()`.
- **Vyzvánění, odložení a horní lišta GUI:**
  - `tick(now_ms)` převede splatné `Accepted` budíky do `ReminderState::Ringing`.
  - `snooze(id, now_ms, snooze_ms = 300000)` vrátí budík z `Ringing` do `Accepted` s novým `fire_at_ms = now_ms + snooze_ms`.
  - `nextActiveReminder()` vrací nejbližší aktivní nebo vyzvánějící budík (`Ringing` má vždy přednost, jinak nejmenší `fire_at_ms`).
