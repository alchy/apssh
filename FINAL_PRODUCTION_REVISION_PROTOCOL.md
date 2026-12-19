# FINAL PRODUCTION REVISION PROTOCOL
## Komplexní hloubková bezpečnostní, architektonická a produkční revize (`APChat` · `APSSH` · `ithaca-lib` · `ap-relay`)

> **Účel dokumentu:** Toto je závazné zadání a prováděcí protokol pro **finální, nezávislou, hloubkovou produkční revizi** celého ekosystému před veřejným nasazením a distribucí. Revizi provádí expertní auditor / revizní tým, který se neúčastnil předchozích vývojových kol, v kombinaci **white-box** (zdrojový kód, kryptografie, IPC, paměťová bezpečnost, build/kontejner) a **black-box / adversarial** (kolapsové scénáře, fuzzing/malformed vstupy, binární a síťová verifikace).

---

## 1. Primární bezpečnostní invariant (North Star)

**Absolutní prioritou #1 je nedotknutelnost lokálních dat, hardwarových klíčů a fyzicky izolované TOTP enklávy v telefonu i při TOTÁLNÍ kompromitaci přístupové a síťové vrstvy (access layer).**

Jakékoli porušení tohoto invariantu představuje automatický **STOP-SHIP (NO-GO)**.

### Nepřátelský model (Threat Model)
Auditor musí všechny vrstvy testovat proti těmto čtyřem třídám útočníků:
1. **Totální kompromitace brány (`ap-relay` / GW):** Útočník ovládá server `ap-relay`, Redis, TLS certifikát i DNS (při absenci DNSSEC). Může modifikovat, zpožďovat, přehrávat, zahazovat i podvrhávat libovolné řídicí či datové zprávy a spolupracovat se škodlivým kontaktem.
2. **Totální kompromitace přístupové / síťové vrstvy (Access Layer Collapse):** Útočník zneužije chybu v síťovém/protokolovém parseru (`ithaca-lib`, Noise/UDP/KCP/WebSocket, `InboundDispatcher`, `CallEngine`, `NalReassembler`, `media_guard`, `Invite`) nebo vyvolá extrémní zátěž (flood/DoS) a získá částečné či úplné ovládnutí síťového vlákna nebo hlavního procesu chatu.
3. **Škodlivý spárovaný kontakt nebo člen skupiny:** Legitimní cizí účet (nebo 1 z až 32 členů skupiny) posílá podvržený `sender_user_fp`, poškozený CBOR/JSON, starší `roster_ver` (downgrade), extrémní `Reminder` intervaly, zfalšované `call.1` (`Hangup`/`ModeChange`/`ProbeAck`), polyglot/EXIF/SVG média nebo masivní UDP záplavu.
4. **Fyzický / lokální přístup k zařízení:** Útočník má přístup k zamčenému telefonu, souborovému systému, SQLite WAL/žurnálu, zálohám OS, schránce (clipboard), screenshotům nebo k lokálnímu IPC (Android Binder, Windows Named Pipe, Apple XPC).

---

## 2. Metodika a závazná pravidla revize

1. **Zero-Trust vůči předchozím tvrzením:** Každé tvrzení v dokumentaci, komentářích i testech musí být ověřeno přímo v aktuálním zdrojovém kódu a výsledných binárkách.
2. **End-to-End sledování toku dat (Taint & Trust-Boundary Tracing):** Auditor musí vysledovat každé nedůvěryhodné pole ze sítě, kamery/QR, schránky nebo souboru až do úložiště, krypto-primitiva a UI.
3. **Žádné slepé skvrny v „lepidle“ (Glue Code):** Zvláštní pozornost věnuj hranicím mezi jazyky a procesy (C++20 ↔ C ABI ↔ JNI / Swift / C# WinRT ↔ Android `:totp` Binder / Windows AppContainer Named Pipe).
4. **Ověření reálného propojení (No Dead Stubs):** Zkontroluj, že produkční klienti skutečně používají živé adaptéry jádra, HW klíče a živou enklávu — nikoli preview/mock stuby nebo softwarové fallback klíče.
5. **Hygiena veřejných repozitářů:** Ověř, že v git historii ani v pracovním stromu nejsou žádné reálné produkční hostnamy, e-maily, privátní klíče, tokeny ani interní odkazy na aplikační repozitář na veřejných webových stránkách GW.

---

## 3. Rozsah hloubkové revize (8 povinných domén)

### Doména 1 — Síťová a kryptografická vrstva (`deps/ithaca-lib/`)
- **Zero-TOFU & Pinning:** Ověř `Device::Options::primary_service_key_pin`, `secondary_service_key_pin` a `ap_device_set_primary_pin(...)`. Neshoda `compat.service_key` musí tvrdě selhat (`VerificationFailed`) bez tichého TOFU fallbacku.
- **HW `DeviceKeys` přes C ABI:** Zkontroluj `ap_device_keys_callbacks` (`signing_public_key`, `agreement_public_key`, `sign`, `agree`, `key_store_name`, `destroy`) — null-checky, bounds, životnost `user_data`, nulování citlivých bufferů (`secureZero`).
- **Izolace účtů a kanálů (`DeviceChannel`):** Ověř `same_account = true` vs. `false` (prolog `"ap/1 e2e-contact"`), nemožnost doručení řídicího `device_list` cizímu účtu, `Session::peerAccountFp()`, `ContactPeers`, `Session::sendBacklogBytes()`.
- **Kanonický `device_id`:** Ověř shodu `deviceIdOf` (`SHA-256("ap-device/1\0" || 65 B SEC1 0x04||X||Y)`) napříč `ithaca-lib`, Androidem, Applem i Windows.
- **Datagramy & Failover:** `NoiseDatagramLink` + `DatagramCipher` (0-RTT HKDF, 64-bit `seq`, 64-paketové anti-replay okno, odmítnutí all-zero a `send_key == recv_key`, ochrana proti busy-loopu, validace `from == peer_`), `RelayFailover` (Active-Passive, zákaz shody primárního a sekundárního klíče).
- **Wire protokol `invite_*`, `contact_remove` a atomická migrace `hello`:** Kontrola stropu `MAX_BOX_BYTES = 16384`, validace CBOR polí, `ControlServer::completeLookup` (ověřování podepsaného `device_list` vN+1 proti `user_public_key` a `held_list_hash`), zákaz aplikace-specifických jmen v `ithaca-lib` (`test_ap_no_app_names`).

### Doména 2 — Brána / Relay server & Kontejner (`relay/`, `Containerfile.ap-relay`)
- **Zero-Knowledge vlastnosti:** Relay nesmí nikdy vidět plaintext zpráv, klíčů ani obsah notifikací (`push.py` posílá výhradně prázdný wake-up).
- **Řídicí handlery (`control.py`, `invites.py`, `groups.py`, `hello.py`, `device_add.py`, `config.py`):**
  - Registrace a autorizace (`_require_registered`, shoda `realm` a `user_id`) pro všechny `invite_*` a `contact_remove` příkazy, strop `16384 B`.
  - Vynucení `max_devices` (1..64) jak v `hello.py`, tak v `device_add.py`; atomická náhrada zařízení při migraci A → B včetně `broadcast.revoke` starého zařízení; nemožnost migrace přes cizí realm.
  - Zákaz `apssh`, `direct`, `route_share` a `punch` pro cizí účty / skupiny (`groups.py`, max 32 členů).
- **Webové rozhraní & distribuce (`home_page.py`, `downloads.py`, `registration.py`):**
  - CSP hlavičky, ochrana proti XSS a path traversal při stahování `.apk` / binárek (`android-arm64`), SHA-256 manifest, absence odkazu na aplikační repozitář (povolen pouze odkaz na repozitář protokolu `ithaca-lib`).
- **Kontejner (`Containerfile.ap-relay`):** Reprodukovatelnost, `pip --require-hashes`, neprivilegovaný uživatel, žádné SUID/SGID binárky, korektní izolace `libap.so` a statické linkování.

### Doména 3 — `apchat` C++20 jádro & C ABI (`apchat/`)
- **Šifrované úložiště (`AeadVfs`, `ChatStoreV2`, `BlobStoreV2`):**
  - 4 KiB AES-256-GCM stránky v `AeadVfs`, `xDlOpen = nullptr`, `SQLITE_OMIT_LOAD_EXTENSION`, 0 bajtů plaintextu v DB souboru, WAL, rollback žurnálu i dočasných souborech.
  - 48 KiB chunked AEAD v `BlobStoreV2`, `secureZero` citlivých bufferů i při chybě `readAt`, bezpečné `blob_import_fd` / Win32 `HANDLE`.
  - Kompletní perzistence a rehydratace po restartu: zprávy, kontakty (vč. `user_public_key`, `signed_device_list`, `nickname`, `company`, `email`, `phone`, `key_verified`, `notify_online`), `contact_devices`, `reminders` (vč. `repeat_weekdays_mask`, `snoozed_until_ms`), `conversations.muted_until_ms`, `ScratchpadEngine` a `app_settings` (**kritická kontrola:** `is_invisible` musí být načteno a aplikováno PŘED prvním připojením k relayi!).
- **Single-Actor & `InboundDispatcher` (`ChatServiceV2`, `IthacaTransportAdapter`):**
  - Jediná brána pro příchozí rámce: přísné ověření podpisu obálky, vazby `peer_signing_pub` ↔ `peer_device` ↔ `origin_device_id`, shody `sender_user_fp == peer_account_fp`, blokování zablokovaných kontaktů a zákaz vkládání do cizí nebo `Self` konverzace.
  - QoS `P0–P4` + anti-HoL watermark (`< 65536 B` přes `Session::sendBacklogBytes()`), ochrana fronty událostí (`> 4096` → `dropped_events`).
- **Funkční moduly:**
  - `Invite` automat: reálný `user_public_key` a ověřený `SignedDeviceList` při `parseInvite` i `openInviteBoxB`, 41zn. Crockford Base32, 256-bit `safetyCode`, okamžité `Device::setContactPeers()` po dokončení.
  - `GroupRosterKeeper` (max 32, anti-downgrade `roster_ver`), `ReminderEngine` (O(1) přepočet opakování bez CPU DoS), `ScratchpadEngine` (word boundary, 48 KiB, 32 revizí), `CallEngine` (`call.1`, `VoiceOpus`/`MusicOpusHq`/`MusicPcm48k` <= 1160 B, `BandwidthEstimator` bez `NaN`/`Inf`, `NalPacketizer`/`NalReassembler`), `media_guard` (magic bytes, zákaz SVG, EXIF/GPS strip, bezpečné přehrání malého videa až po kompletním zápisu na disk).
- **Migrace A → B & `wipeDevice()`:**
  - Atomický WAL snapshot + volitelné bloby re-šifrované pod novým `master_key` telefonu B + `SHA-256` integrita, 64 KiB streamované AEAD chunky (`.apbackup` / P2P Wi-Fi Noise PSK), bezpečný přenos `user_private_key` a relay pinů.
  - `wipeDevice()`: odpojení, odhlášení push, crypto-shred `AeadVfs` a `BlobStoreV2`, smazání profilu.
- **C ABI (`apchat_c_v2.h/.cpp`):** Žádné C++ výjimky přes `extern "C"`, thread-safe čtení `last_error` pod zámkem, strukturovaný chybový kontrakt `{code, category, relay_error, retry_after_sec}` bez úniku interních detailů, `SecretJsonWiper`, `apchat_v2_buffer_free`.

### Doména 4 — Fyzicky izolovaná TOTP enkláva (`libapchat_totp`)
- **Binární izolace:** `libapchat_totp` nesmí linkovat SQLite, `apchat_v2`, síťovou vrstvu `ithaca-lib` ani žádnou část chatu (ověřit v `CMakeLists.txt` i binárně přes `otool -L` / `readelf -d`).
- **Kryptografie trezoru (`TotpVault`):** 600 000 iterací PBKDF2-HMAC-SHA256, autentizovaný `backoff_mac` (odolnost proti modifikaci počítadla pokusů na disku), bezpečná validace PINu i čistě číselného 3×3 gesta, `secureZero` všech klíčů a seedů.
- **Export, import a migrace (`totp_export`, `totp_c.h/.cpp`):**
  - `.aptotp` (RFC 9106 Argon2id + BLAKE2b + AEAD), deterministická **UTF-8 NFC normalizace passphrase** (křížová kompatibilita macOS NFD ↔ Android/Windows NFC).
  - Offline Base45 multi-QR (`MultiQrAssembler` s pevným stropem RAM, odolnost proti přeházeným/poškozeným/duplicitním chunkům), `apchat_totp_import_multi_qr`, `apchat_totp_generate_passphrase` (entropie z CSPRNG), `apchat_totp_export_entry_uri` (pouze při odemčeném trezoru, korektní URL-encoding).
- **Enclave Escape Test:** Pokud útočník získá RCE v hlavním procesu `apchat`, ověř, že nedokáže vytěžit TOTP seedy, obejít PIN/gesto/biometrii, vynutit tichý export `.aptotp` ani snížit `kdfIterations`.

### Doména 5 — `apssh` aplikace (`apssh/`)
- Striktní oddělení realmu a binárky od `apchat`.
- `AccessControl` (rate-limit, autorizace), `PamVerifier`, ořezaná `libssh` bez SFTP/SCP/pcap, `APSSH_ENABLE_TEST_HOOKS=OFF` v Release.
- Lokální web UI (`on_first_visit`), práva citlivých souborů `0600`, žádné úniky hesel/klíčů v paměti ani v logu.

### Doména 6 — Nativní klienti (Android · Apple · Windows)
- **Android (`apchat/clients/android/`, `apssh/clients/android/`):**
  - Izolovaný proces `android:process=":totp"`, kontrola `Binder.getCallingUid()`, synchronizace `vaultLock`, `ITotpEnclave.aidl` (žádný únik `K_qr`+`pin6` ani TOTP seedů do hlavního procesu).
  - JNI (`apchat_jni.cpp`, `apchat_totp_jni.cpp`): `GlobalRef`, `inFlight` guard bez self-deadlocku, `jbyteArray` místo `String` pro hesla/PINy, `try/catch` kolem všeho, žádné ART CheckJNI chyby (`Modified UTF-8`).
  - `BiometricTotpUnlocker` (`BIOMETRIC_STRONG`, `CryptoObject`, `APBW` + GCM AAD, `0600`/`fsync`/`ATOMIC_MOVE`), `PatternLockGrid` (čisté ASCII číslice v `ByteArray`, 2× potvrzení, okamžitý wipe `pendingBiometricSecret` při zamčení i `ON_STOP`).
  - `AndroidKeystoreAdapter`: StrongBox → TEE fail-closed, oddělený podpisový + `PURPOSE_AGREE_KEY` pár + `deleteKey()`, kanonický DER + Low-S, kanonický `device_id`.
  - Živé napojení (`MainActivity.kt` volá `open()`/`start()`, `APChatViewModel` živé intenty/události, 600k PBKDF2 a Keystore mimo UI vlákno na `Dispatchers.IO`).
  - Bezpečnost OS a UX: `FLAG_SECURE`, `EXTRA_IS_SENSITIVE`, `data_extraction_rules.xml`, Android 15 `safeDrawingPadding()`/`imePadding()`, `BackHandler`, kamera (`CAMERA` permission s `uses-feature required="false"`), QR skener + 41zn. fallback + 64-hex `safetyCode` s `invite_reject`, Zero-Brick 5kroková migrace A→B, kanonický R1/R2 průvodce a 6stavová diagnostika (vč. červeného MITM banneru bez tlačítka „Ignorovat“).
- **Apple (`apchat/clients/apple/`, `apssh/clients/apple/`):**
  - Živý `LiveAPChatCoreAdapter` + `LiveTotpEnclaveAdapter` v `APChatApp.swift` (0 preview stubů v produkci), 0 křížového linkování mezi `APTotpBridge` a `APCoreBridge`.
  - `SecureEnclaveAdapter` (`loadOrCreate` s perzistentním `applicationTag`, oddělený pár klíčů + `deleteKey()`, fail-closed, kanonický DER + `device_id`), `LAContext` biometrie, `Unmanaged` wake callback lifecycle, `memset_s`, 90s auto-lock a citlivá schránka.
  - `NSCameraUsageDescription`, `CIQRCodeGenerator` + `AVCaptureMetadataOutput` + 41zn. fallback, iPhone compact `NavigationStack`, reálný `gatewayState()`, R1/R2 průvodce a 6stavová diagnostika.
- **Windows (`apchat/clients/windows/`, `apssh/clients/windows/`):**
  - AppContainer `APChat.TotpHelper` (0 síťových capabilities, 4B length-prefixed Named Pipe `<= 64 KiB`, user SID ACL).
  - Živé `Core.TryOpenNative(...)` + `apchat_v2_snapshot` + `CoreEventsDrained` + Win32 `apchat_v2_blob_import_handle`, `ReaderWriterLockSlim` + `DispatcherQueue` bez deadlocku, `ZeroMemory`, `IsAllowedInHistory = false`.
  - `WindowsTpmKeyAdapter` (`SafeNCrypt`, bez přepsání klíče při přechodné chybě TPM, kanonický `device_id`), First-Run brána, `<DeviceCapability Name="webcam" />` + QR, funkční Nastavení a 6stavová diagnostika.

### Doména 7 — Kolapsové, útočné a přetěžovací scénáře
Auditor musí aktivně ověřit všechny následující scénáře:
1. **Protocol & Realm Mismatch:** `same_account = true` vs. `false`, pokus o `apssh`/`direct`/`punch` z kontaktu v `apchat`, kolize nebo nesoulad `device_id` mezi platformami.
2. **Injekce a podvržení identity:** Podvržený `sender_user_fp`, neplatný podpis, `roster_ver` downgrade, reflection útoky (`remote_salt == local_salt`, `send_key == recv_key`, `secondary_key == primary_key`), injekce v `otpauth://` URI, path traversal (`../`, Windows `CON`/`NUL`), HTML/CSP bypass na GW.
3. **Flood / DoS / Resource Exhaustion:** UDP záplava (`seq = 0`, `seq = UINT64_MAX`, replay), `frame_id = UINT32_MAX` v `NalReassembler`, glare a záplava `call.1`, `NaN`/`Inf` v `BandwidthEstimator`, přetečení fronty událostí (`> 4096`), HoL blocking velkých blobů nad P0/P1, CPU DoS v `ReminderEngine` (`fire_at_ms = 1970`), RAM DoS v `MultiQrAssembler` / Named Pipe (`> 64 KiB`) / `blob_import_fd`.
4. **Total Access-Layer Collapse:** Jaká je přesná hranice škod (Blast Radius), když útočník plně ovládne `ap-relay` nebo síťový parser klienta.

### Doména 8 — Matice odolnosti externích linkovaných knihoven
Auditor musí ověřit chování při neočekávaných návratových hodnotách, chybách a hraničních vstupech u každé linkované knihovny:

| Externí knihovna / vrstva | Povinné nečekané stavy k ověření |
|---|---|
| **Mbed TLS / PSA Crypto** | Selhání `psa_crypto_init()` / `psa_generate_random()`, all-zero a low-order X25519 body (RFC 7748), zkrácený/poškozený ciphertext, nevyčištěný stack/heap po chybě AEAD/HKDF. |
| **SQLite3 (`AeadVfs`)** | `SQLITE_FULL`, `SQLITE_CORRUPT`/`SQLITE_IOERR`, `SQLITE_BUSY`/`LOCKED`, iOS background suspend (`0xdead10cc`), zakázané `xDlOpen`, nulový plaintext ve WAL/žurnálu/temp. |
| **`nlohmann/json`** | Hluboce zanořený JSON (stack overflow), neplatné UTF-8, `parse_error`/`type_error`/`bad_alloc` výjimky nesmí uniknout přes `extern "C"` ani JNI (`std::terminate`). |
| **KCP (`ithaca-lib/3rd-party`)** | Poškozené hlavičky segmentů, manipulace s `wnd`, neomezený růst front. |
| **`libssh` (`apssh`)** | Skutečně vypnuté SFTP/SCP/pcap, pouze silné algoritmy, čištění tajemství v paměti. |
| **Android KeyStore / Biometric / Binder / ART** | `StrongBoxUnavailableException`, `KeyPermanentlyInvalidatedException`, `AEADBadTagException`, `UserNotAuthenticatedException`, `DeadObjectException` (`:totp` kill), ART CheckJNI, Binder race. |
| **Apple Security / Keychain / LAContext / ARC** | Chyby `SecItemCopyMatching`/`SecKeyCreateRandomKey`, `CFError` leaky, `Unmanaged` pointer po deallocu, přechod `scenePhase` na pozadí. |
| **Windows NCrypt / NamedPipe / WinRT** | Přechodná chyba TPM vs. `NTE_BAD_KEYSET` (nesmí přepsat klíč!), Win32 `HANDLE` vs. CRT `fd`, rozpad pipe / OOM před kontrolou délky, `DispatcherQueue` deadlock. |
| **Kamera / QR (`ZXing`, `CameraX`, `AVFoundation`)** | Poškozený/obří QR payload, ne-UTF-8 bajty, odepřené oprávnění ke kameře (korektní 41zn. fallback), neuzavřená kamera při odchodu z obrazovky. |

---

## 4. Tvrdé ověřovací brány (Hard Release Gates)

Před vydáním verdiktu **GO** musí projít **všechny** následující technické brány bez výjimky:

| Brána | Ověřovací krok / příkaz | Povinný výsledek |
|---|---|---|
| **G1: `ithaca-lib` testy** | `ctest --output-on-failure` v `deps/ithaca-lib/build` (vč. `test_ap_no_app_names`) | 100 % AP/crypto/transport/C-API testů PASS |
| **G2: `relay` testy & lint** | `pytest relay/tests` + `codemap.py --lint --root relay` | 100 % PASS, 0 chyb, 0 varování |
| **G3: `apchat` & `apssh` C++ testy** | `ctest --output-on-failure` v `build-apchat` a `build-apssh` | 100 % PASS, 0 varování u upravených cílů |
| **G4: Binární izolace TOTP** | `otool -L` (macOS) / `readelf -d` (Linux/Android `.so`) na `libapchat_totp*` | **0** vazeb na SQLite, `apchat_v2` i síť |
| **G5: Android build & podpis** | `gradle testDebugUnitTest assembleRelease` + `apksigner verify --verbose` | 100 % PASS pro `apchat-android.apk` i `apssh-android.apk` |
| **G6: Apple testy** | `swift test` v `apchat/clients/apple` a `apssh/clients/apple` | 100 % PASS |
| **G7: Windows validace** | Validace XAML/XML/C# projektů (`apchat/clients/windows`, `apssh/clients/windows`) | 0 chyb |
| **G8: Hygiena veřejných repozitářů** | Audit git diff/tree na reálné hostnamy, e-maily, klíče, secrets a odkazy na aplikační repo na GW stránkách | 0 nálezů |
| **G9: Kontejner `ap-relay`** | Build `Containerfile.ap-relay` + ověření dostupnosti `/`, `/apchat`, `/apssh` a stažení obou `.apk` + SHA-256 | Clean build, funkční distribuce, 0 SUID/SGID |

---

## 5. Požadovaný formát výstupní revizní zprávy

Auditor dodá jednu ucelenou zprávu v této přesné struktuře:

1. **Executive Summary & Finální verdikt:**
   - **GO:** 0 Critical, 0 High, všechny brány G1–G9 splněny, primární invariant 100 % zachován.
   - **CONDITIONAL GO:** 0 Critical, max. drobné High/Medium s okamžitým plánem nápravy před veřejným nasazením.
   - **NO-GO:** Jakýkoli Critical nález, porušení primárního invariantu, nepropojený produkční stub nebo selhání jakékoli brány G1–G9.
2. **Katalog nálezů (`Critical` / `High` / `Medium` / `Low` / `Informational`):**
   - Pro každý nález povinně uveď: ID, prioritu, přesnou cestu k souboru a řádky, dotčenou doménu, reprodukovatelný Proof-of-Concept / útočný scénář, dopad na primární invariant, přesný návrh opravy a návrh regresního testu.
3. **Vyplněná Matice odolnosti externích knihoven** (stav `PASS` / `PARTIAL` / `FAIL` + důkazy z kódu pro každý řádek tabulky z Domény 8).
4. **Výsledky ověřovacích bran G1–G9** (přesné počty testů a výstupy binárních kontrol).
5. **Analýza Blast Radiusu & Incident Response Runbook („Totální kolaps bezpečnostní vrstvy“):**
   - Přesná tabulka: která data a klíče zůstávají nedotčena při (a) kompromitaci `ap-relay`, (b) RCE v síťovém parseru, (c) kompromitaci jednoho spárovaného zařízení, (d) krádeži zamčeného telefonu.
   - Krok-za-krokem postup uživatele a provozovatele: okamžité `revoke_device`, přepnutí na čistý sekundární relay s novým X25519 pinem, záchrana TOTP přes offline `.aptotp` / multi-QR a kryptografický wipe starého zařízení (`wipeDevice()`).
