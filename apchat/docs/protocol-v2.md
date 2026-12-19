# Protokol `apchat` v2 – Formální specifikace

Závazná specifikace aplikačního protokolu `apchat` verze 2 nad E2E šifrovaným kanálem `ithaca::ap::DeviceChannel`. Protokol v2 je čistý řez bez zpětné kompatibility s verzí 1. Formální gramatika je v [protocol-v2.cddl](protocol-v2.cddl).

---

## 1. Rámování a deterministické CBOR

- **Rámec na drátě:** `uint16_be(delka) ‖ body`, kde `1 <= delka <= 65519`.
  - Strop `65519` bajtů odpovídá maximálnímu plaintextu jednoho Noise rámce v `DeviceChannel` (65 535 − 16 B AEAD tag).
  - Rámec s délkou `0` nebo `> 65519` ukončí relaci s chybou `frame_length`.
- **Kódování těla (`body`):** přísné deterministické CBOR podle RFC 8949 §4.2.1 (podmnožina `ithaca::ap::codec`):
  - Povolené typy: nezáporná celá čísla (`0..2^64-1`), `bstr`, UTF-8 `tstr`, pole, mapy s textovými klíči, `bool`.
  - Zakázané: tagy, záporná čísla, floaty, `null`, neurčité délky, nekanonické délky, neseřazené nebo duplicitní klíče, trailing bajty, hloubka vnoření `> 8`.
  - Každý rámec je CBOR mapa s přesně danými klíči (včetně `"type"`). Neznámý nebo chybějící klíč znamená okamžité odmítnutí rámce.

---

## 2. Vyjednání relace (`hello`)

První rámec z obou stran po navázání `DeviceChannel` musí být `hello`:

- `protocol_versions`: přísně vzestupný seznam 1..8 čísel verzí (`[2]` pro v2).
- `device_id`: 32 B identifikátor odesílajícího zařízení (musí odpovídat ověřené identitě kanálu).
- `capabilities`: přísně vzestupný, unikátní seznam 0..32 ASCII tokenů (`0x21..0x7E`, 1..32 B, např. `["blob.1", "call.1", "group.1", "presence.1", "reminder.1", "scratchpad.1", "text.1"]`). Stejné ASCII omezení (`0x21..0x7E`) platí pro `message.kind`, `call_*.codecs`/`codec` a `call_candidate.addr`.

---

## 3. Identifikátory konverzací

| Druh (`kind`) | Výpočet `conversation_id` (16 B) |
|---|---|
| `self` | `SHA-256("apchat-self/2\0" ‖ user_fp)[0..16]` |
| `contact` | `SHA-256("apchat-contact/2\0" ‖ min(fp_a, fp_b) ‖ max(fp_a, fp_b))[0..16]`, kde `fp_a != fp_b` |
| `group` | Náhodných 16 B (`group_id`), vygenerovaných zakladatelem skupiny |

`user_fp` je 32 B otisk účtu (`SHA-256` veřejného klíče účtu).

---

## 4. Jednotná podepsaná obálka (`message`)

Všechny trvalé události modulů se přenášejí v jednotném rámci `message`:

- `conversation_id` (16 B), `origin_device_id` (32 B), `stream` (8 B), `seq` (`1..2^53-1`), `sent_at_ms` (`0..253402300799999`), `kind` (`1..32` B ASCII/UTF-8, např. `"text.1"`), `roster_ver` (`0` pro `self`/`contact`, `>= 1` pro `group`), `payload` (deterministická CBOR mapa modulu), `sig` (64 B surový ECDSA-P256 `r ‖ s`).

### Doménový digest a podpis bez re-serializace

Aby byl možný bezpečný skupinový gossip bez nutnosti re-serializovat cizí `payload`, podepisuje a ověřuje se doménový `SHA-256` digest nad **surovým kanonickým CBOR výřezem** `payload`:

```text
envelope_digest = SHA-256(
    "apchat-msg-v2\0"
  ‖ conversation_id (16 B)
  ‖ origin_device_id (32 B)
  ‖ stream (8 B)
  ‖ uint64_be(seq)
  ‖ uint64_be(sent_at_ms)
  ‖ uint32_be(len(kind)) ‖ kind
  ‖ uint64_be(roster_ver)
  ‖ uint32_be(len(payload_raw_cbor)) ‖ payload_raw_cbor
)
sig = ECDSA-P256-SHA256(device_signing_priv, envelope_digest)
```

Dekodér `decodeFrameV2` extrahuje `payload_raw_cbor` přímo z příchozího bajtového rozsahu (po přísné CBOR validaci celého rámce). Změna jediného bajtu v libovolném poli nebo v `payload` zneplatní `sig`.

---

## 5. Pull-based `BlobTransfer`

- **Práh režimů:**
  - `direct`: `size_bytes <= 8 MiB` (`8 388 608 B`) – bez uživatelského škrcení, nativní média se stahují ihned.
  - `big`: `8 MiB < size_bytes <= 100 MiB` (`104 857 600 B`) – vyžaduje potvrzení příjemce, odesílatel škrtí rychlost přes token-bucket.
  - Soubory `> 100 MiB` jsou odmítnuty.
- **Rámce:**
  - `blob_request { conversation_id, blob_id, offset, max_bytes }` (`1 <= max_bytes <= 49152` = 48 KiB).
  - `blob_chunk { blob_id, offset, data, eof }` (`data.size() <= 49152`).
  - `blob_cancel { blob_id, reason }`.
- Příjemce řídí tok (max. 4 chunky v letu ≈ 192 KiB RAM) a ověřuje `SHA-256` celého blobu před atomickým uložením.

---

## 6. Pětistupňová QoS priorita (`P0..P4`)

| Priorita | Rámce |
|---|---|
| **P0** (nejvyšší) | `bye`, `hello`, signalizace modulu `call.1` (a starší nahrazené rámce `call_*`) |
| **P1** | `ack`, `sync`, `message` |
| **P2** | `presence`, `typing`, `read` |
| **P3** | `blob_request`, `blob_chunk`, `blob_cancel` pro `direct` (`<= 8 MiB`) |
| **P4** (nejnižší) | `blob_request`, `blob_chunk`, `blob_cancel` pro `big` (`> 8 MiB`, token-bucket) |

---

## 7. Efemérní rámce (mimo trvalé úložiště)

- `presence`: stavy `"available"`, `"away"`, `"busy"`, `"sleep"` (zprávy se doručují, uživatel nesleduje zařízení), `"unavailable"` + poznámka `<= 128 B` a `changed_at`.
- `typing`: indikace psaní v `conversation_id`.
- `read`: kurzor přečtení `(conversation_id, origin_device_id, stream, seq, read_at_ms)`.
- `call.1` (efemérní signalizace 1:1 hovorů s prioritou `P0`, neukládá se trvale do historie chatu): autoritativní signalizace hovorů (`offer`, `answer`, `mode_change`, `probe_ack`, `hangup`, `decline`, `busy`). Starší rámce `call_invite` / `call_answer` / `call_reject` / `call_hangup` / `call_candidates` / `call_stats` jsou modulem `call.1` nahrazeny. Samotná média běží mimo tento kanál přes `NoiseDatagramLink`.

---

## 8. Moduly (`IChatModule`, sans-I/O)

1. **`text.1`:** textové zprávy (`1..8192 B` UTF-8 bez zakázaných řídicích znaků) s volitelným deskriptorem přílohy.
2. **`scratchpad.1`:** až **32** sdílených poznámkových bloků na konverzaci, max **48 KiB** (`49152 B`) textu na pad (zaručí, že se celý pad vždy vejde do jednoho `65519 B` rámce v2), přejmenování oběma stranami, commit na hranici slov, oddělené per-field Lamportovy LWW registry (`title`, `text`, `deleted`) s deterministickým řešením souběžných konfliktů a kruhovým bufferem až **32 revizí** na pad.
3. **`group_roster.1`:** verzovaný seznam členů skupiny (max **32** členů, min. 1 admin, každý člen má ověřenou vazbu `user_fp == SHA-256(pub)` a unikátní klíč), řetězený přes `prev_hash = SHA-256("apchat-roster-v2\0" ‖ canonical_cbor_without_sig)`, podepsaný adminem předchozí verze (`admin_sig`). Skupinové zprávy nesou `roster_ver` a při přijímání gossipu se vyžaduje `roster_ver == latest_version` a aktivní členství autora v aktuálním rosteru (ochrana proti downgrade útoku odvolaného člena).
4. **`reminder.1`:** časová připomínka / budík (`reminder_id` 16 B, `op: "offer" | "accept" | "decline" | "ack" | "cancel"`, `fire_at_ms` UTC ms, `text` 1..256 B UTF-8 bez řídicích znaků, `repeat_weekdays_mask` `0..0x7F` kde bity `0..6` = `Po..Ne`, `0` = jednorázový budík). Striktní stavový automat: `offer` vytvoří vždy stav `pending` (nikdy rovnou `accepted`), pouze příjemce smí `accept` / `decline` / `ack`, pouze odesílatel smí `cancel` (v `self` konverzaci „Já – Poznámky“ je odesílatel i příjemce týž účet, takže uživatel smí přijmout i potvrdit vlastní budík); `tick(now_ms)` převede `accepted` budíky po termínu do `ringing`, `snooze(id, now_ms, snooze_ms = 300000)` (max. 24 h) vrátí `ringing` do `accepted` s novým časem `now_ms + snooze_ms` při zachování původního `base_time_of_day_ms` pro opakování a `nextActiveReminder()` vrací aktivní budík pro horní lištu GUI (`ringing` má vždy přednost, jinak nejmenší `fire_at_ms`). Strop proti spamu je max. **16** aktivních (`pending` + `accepted` + `ringing`) a max. **64** celkem uchovávaných připomínek na konverzaci (při překročení se mažou nejstarší terminální záznamy).
5. **`call.1` (autoritativní signalizace hovorů, QoS P0, efemérní bez ukládání do chatu):** 1:1 Direct Call (hlas, hudební režim 48 kHz / PCM bez komprese a adaptivní video).
   - **Stavový automat (`CallState`):** `idle` → `outgoing_ringing` / `incoming_ringing` → `connecting` → `active` → `ended`. Striktní validace přechodů, shody `(call_id, conversation_id, sender_user_fp)` a deterministický glare tie-breaker podle vyššího `call_id`; okamžité nulování `media_salt` a dočasných 0-RTT klíčů přes `crypto::secureZero` po přechodu do `ended`.
   - **Autentizované signalizační payloady (`call.1`, deterministické CBOR):**
     - `offer`: `call_id` (16 B, nenulové), `audio_profile` (`"voice_opus" | "music_opus_hq" | "music_pcm_48k"`), `video_enabled`, `relay_fallback_allowed`, `media_salt` (32 B nenulové, musí se lišit od `media_salt` protistrany pro HKDF-SHA256 odvození 0-RTT mediálních klíčů).
     - `answer`: `call_id`, `accepted_profile`, `video_enabled`, `media_salt` (32 B nenulové, odlišné od `offer.media_salt`).
     - `mode_change`: `call_id`, `audio_profile`, `video_enabled` (živé přepnutí za běhu hovoru, např. `voice_opus` ↔ `music_pcm_48k`).
     - `probe_ack`: `call_id`, `rtt_ms`, `loss_pct_x100` (`0..10000`), `estimated_kbps`, `probe_seq` (přísně rostoucí), `timestamp_ms`.
     - `hangup` / `decline` / `busy`: `call_id`, `reason` (`0..64 B` UTF-8).
   - **Audio profily:** `voice_opus` (Opus 24–48 kbps, 48 kHz, 20 ms, FEC+DTX), `music_opus_hq` (Opus 128–192 kbps fullband bez voice-bandpass filtru a bez DTX), `music_pcm_48k` (nekomprimované 48 kHz 16-bit PCM mono 10 ms / stereo 5 ms = 960 B `<= 1160 B` bez fragmentace a bez ořezu frekvencí).
   - **EWMA odhad pásma s hysterezí (`BandwidthEstimator`):** upgrade až po 3 s stabilního nadbytku pásma, downgrade ihned při ztrátovosti `> 5 %` nebo nedostatku pásma (`< 250 kbps` `VoiceOpus`, `250–900 kbps` `+ Video360p`, `>= 900 kbps` `+ Video720p`; v hudebním režimu má audio absolutní prioritu před videem: `>= 850 kbps` mono / `>= 1650 kbps` stereo → `MusicPcm48k`, jinak automaticky `MusicOpusHq` 160 kbps s upozorněním uživatele).
   - **Video NAL paketizace:** fragmentace NAL jednotek do datagramů `<= 1160 B` (12 B hlavička + max 1148 B payload, předem autentizováno `NoiseDatagramLink`) + wraparound-safe reassembly (RFC 1982) a okamžité `requestKeyframe()` (PLI) při detekci ztráty paketu.

---

## 9. Oddělení vrstev (`layers.json`)

Vrstvy jsou staticky vymáhány nástrojem `codemap.py --lint --layers apchat/docs/layers.json`:

- `apchat_protocol_v2` → `core`, `crypto`, `ap_codec`, `ap_secure` (100 % sans-I/O).
- `apchat_modules` → `core`, `crypto`, `ap_codec`, `ap_secure`, `apchat_protocol_v2` (100 % sans-I/O).
- `apchat_totp` → **výhradně** `core`, `crypto`, `io` (fyzicky oddělená enkláva, nikdy nelinkovaná do `apchat_core` ani síťových vrstev).
