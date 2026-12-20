# FINÁLNÍ REVIZNÍ ZPRÁVA — APChat · APSSH · ithaca-lib · ap-relay

Stav repozitáře: HEAD `d758302` (během revize posunut z `b8ea795`), submodul `deps/ithaca-lib` připnut na `39b1ee2`, pracovní strom submodulu je od 09:07 „dirty“ (36 souborů, netestováno). Všechny cesty jsou relativní ke kořeni `/Users/j/Projects/apssh`. Reálné hostnamy provozovatele jsou redigovány jako `<domena>`; doména zůstává viditelná jen v názvu Android balíčku v cestách (veřejný identifikátor).

---

## 1. Executive Summary & Finální verdikt

### Verdikt: **NO-GO**

Podle §5 protokolu stačí k NO-GO kterákoli z těchto podmínek. Splněny jsou všechny čtyři nezávisle:

| Podmínka NO-GO | Stav |
|---|---|
| Jakýkoli Critical nález | 9 Critical (C-01 až C-09) |
| Porušení primárního invariantu | Ano: TOTP seedy v telefonu chrání při RCE v hlavním procesu jen PIN/gesto (C-05), na iOS běží trezor v procesu chatu (C-06) |
| Nepropojený produkční stub | Ano: v2 transport (C-01), Android APChat bez sítě (C-02), párování kontaktů Android i Apple (C-03, C-04), simulované jádro apssh Android (C-09), push (H-06), hovory (H-05) |
| Selhání brány G1–G9 | G8 FAIL; G5 a G7 NOT_RUN; G1, G6, G9 PARTIAL. Splněny jsou jen G2, G3 a G4 (G4 pouze macOS arm64) |

### Počty nálezů po deduplikaci

Z 216 doménových a bránových nálezů vzniklo 126 položek: **9 Critical, 21 High, 53 Medium, 38 Low, 5 Informational**. U C-07, C-08 a C-09 dala prioritu Critical jedna doména a ostatní High (rozpětí je uvedeno u nálezu); verdikt na nich nezávisí, zbylých šest Critical je nesporných.

### Co drží

- **Kryptografické jádro ithaca-lib:** Noise NN/NK, auth-frame, podepsaný device_list, CBOR kodek, anti-replay, C ABI adaptér HW klíčů. Čtením kódu nenalezena paměťová chyba, RCE ani únik klíčů. S nastaveným pinem relay nepodvrhne identitu brány ani obsah E2E.
- **Řídicí vrstva relaye:** autorizace `invite_*`/`contact_remove`/`group_edges_sync`, strop 16384 B, `max_devices` 1..64, atomická migrace A→B, CSP, path traversal, hardening kontejneru.
- **Linková izolace TOTP:** `libapchat_totp` a `apchat-totp-helper` na macOS arm64 nemají vazbu na SQLite, `apchat_v2` ani síť (G4).
- **Mobilní HW klíče zařízení:** P-256 v Android Keystore (StrongBox/TEE, fail-closed) a Secure Enclave jsou neexportovatelné.
- **apssh:** žádné RCE před autentizací, výchozí stav zakázáno, silné algoritmy, libssh bez SFTP/SCP/pcap. APSSH Android a Apple jsou napojeny na živé jádro.

### Co nedrží (hlavní důvody NO-GO)

1. **Produkt neplní základní funkci.** Žádný v2 klient neotevírá ani nepřijímá relace; zprávy se mezi zařízeními nedoručí na žádné platformě (C-01). Android APChat nemá transport vůbec (C-02).
2. **Ověření identity kontaktu je na Androidu i Apple falešné.** UI ukazuje lokálně vymyšlený nebo náhodný safety code a uloží kontakt s vymyšleným otiskem (C-03, C-04).
3. **Enclave Escape Test neprochází nikde.** Klíč trezoru je jen PBKDF2(PIN); Android `:totp` sdílí UID, soubory i Keystore s hlavním procesem (C-05); iOS/macOS SwiftUI má trezor v procesu chatu (C-06); desktop helper je běžný podproces se souborovým KEK (C-08).
4. **Desktop po odstranění WinUI nemá HW klíče.** Master klíč DB i klíče zařízení jsou soubory v profilu (C-07). Protokol v částech Windows (D6, D8, G7) popisuje neexistující architekturu (I-01).
5. **Distribuční řetězec není ověřitelný.** Žádný podpis vydavatele (H-07), žádný APK ani build skript pro Android (H-08), Apple klienta nelze zabalit (H-17), reálné hostnamy v git historii (H-09).

### Minimální podmínky pro opakování revize

Odstranit C-01 až C-09, rozhodnout rozsah vydání (hovory, push, přílohy: dodělat, nebo odstranit z UI), aktualizovat protokol na skutečnou desktopovou architekturu, zmrazit strom (commit submodulu) a zopakovat G1–G9 na strojích s Xcode, Android SDK, Windows MSVC a amd64 kontejnerovým hostem.

---

## 2. Katalog nálezů

Konvence: „Sloučeno z“ uvádí původní ID. Priorita je hodnota po verifikaci; kde se domény lišily, je uvedeno rozpětí a zvolena vyšší hodnota. Stav: CONFIRMED / PLAUSIBLE / UNVERIFIED (nálezy bran bez samostatné verifikace jsou UNVERIFIED, pokud je nepotvrdila doménová verifikace).

### 2.1 Critical

#### C-01 · Jádro v2 není propojeno se sítí: zprávy se mezi zařízeními nedoručí na žádné platformě
- **Sloučeno z:** D3-01, X2-01 · **Doména:** 3, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/src/v2/ithaca_transport.cpp:412-450`; `apchat/src/v2/service.cpp:776-778, 1428-1430, 3258-3264`; `apchat/app/chat_gui_app.cpp:388-392`; `apchat/src/chat_service.cpp:420, 916`
- **Scénář:** `pumpSessionInbound`/`pumpSessionOutbound` nemají žádného volajícího; `Device::connectTo`/`acceptIncoming` volá jen legacy v1 (CLI). C ABI nikde nečte `device.waitEvents()`. `send_text` zprávu uloží a zařadí do fronty v RAM, kterou nikdo nevybírá; po 4096 rámcích vrací Busy až po uložení zprávy. Sync a BlobRequest jsou no-op. Dispatcher, QoS, CallEngine a NalReassembler jsou dosažitelné jen z testů.
- **Dopad na invariant:** Neporušuje (nic se nepřijímá). Nepropojený produkční stub základní funkce, automatické NO-GO. Síťové ochrany domény 3 jsou v produkci neověřitelné.
- **Oprava:** Správce relací v `IthacaTransportAdapter` (čtení `waitEvents`, `acceptIncoming` pro apchat, `connectTo` na zařízení kontaktů, pump na relaci), Hello/Sync/Ack, přenos blobů, fronta odvozená z DB (`peer_have`). Současně opravit M-05 (fronta bez adresáta).
- **Regresní test:** E2E dvou instancí `apchat_v2_open` přes testovací relay: `send_text` na A vyvolá `message_added` na B; příloha dorazí; sync po restartu; žádné Busy po 4096 zprávách offline.

#### C-02 · Android APChat nemá transport ani registraci: průvodce R1/R2 je UI stub
- **Sloučeno z:** D6a-01, X2-02 · **Doména:** 6a, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:521-524, 806, 1871-1892`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/DeviceRegistrationWizard.kt:513-563`; `apchat/src/v2/apchat_c_v2.cpp:1041-1052, 1631-1634`
- **Scénář:** Konfigurace jádra obsahuje jen `store_dir` a `master_key_hex`; bez `profile_dir` jádro transport nevytvoří a `register_account`/`gateway_connect`/`pair_start`/`revoke_device` vrací Unsupported. Kotlin tyto intenty ani neodesílá. `registerDevice` jen nastaví `isRegistered=true`. Zadaný relay pin se neuplatní. Oprava původního scénáře: průvodce se po restartu nejspíš neukáže vůbec, protože snapshot `self` vrací `user_fp` odvozený z klíče zařízení (nespouštěno).
- **Dopad na invariant:** Produkční stub (§2.4); pinning relaye na Androidu jen deklarovaný.
- **Oprava:** Předat `profile_dir`, relay a piny; průvodce napojit na `set_relay`, `gateway_connect`, `register_account`, `pair_start`/`pair_approve`; `isRegistered` výhradně z `gateway.registered`.
- **Regresní test:** Instrumentační test proti testovacímu relayi: po průvodci `has_transport=true` a `registered=true`; `registerDevice` bez úspěchu jádra nenastaví `isRegistered`.

#### C-03 · Android: lokálně vymyšlený safety code a bezpodmínečně „ověřený“ kontakt
- **Sloučeno z:** D6a-02, X1-01, X2-03 · **Doména:** 6a, X1, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:1419-1431, 1462-1517, 1519-1553, 1955-1959`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/ContactsScreen.kt:372-388`; `apchat/src/v2/apchat_c_v2.cpp:1824-1846`; `apchat/src/v2/service.cpp:1712-1723`
- **Scénář:** Po skenu se okamžitě zobrazí `SHA-256("apchat-safety/v2:"+token)` jako bezpečnostní kód (funkce samotného tokenu). `invite_fetch` bez `box_a` skutečný kód nevrací. Role jsou prohozené (skener volá `invite_done`, tvůrce `invite_accept`). `confirmInviteSafetyCode` bez ohledu na výsledek volá `upsert_contact(key_verified=true)` s otiskem odvozeným hashem; jádro to přijme bez kontroly. `createPersonalInvite` ukáže lokálně vygenerovaný token/QR před odpovědí jádra.
- **Dopad na invariant:** Klíče ani seedy neunikají. Ověření identity protějšku je fiktivní; stub v bezpečnostní cestě.
- **Oprava:** Odstranit `deriveDeterministicPreviewSafetyHex`, `generateLocalBase32Token41` a `normalizeOrDeriveHex` z toku; kód a QR jen z odpovědi/události jádra; opravit role; kontakt zakládá jádro; v C ABI zakázat `key_verified=true` přes `upsert_contact`.
- **Regresní test:** Fake port vracející `invite_fetch` bez `safety_code_hex`: kód prázdný, potvrzení neaktivní, žádný `upsert_contact`. C++ test: `upsert_contact` s `key_verified=true` pro neznámý `user_fp` vrací InvalidArgument.

#### C-04 · Apple: párování kontaktů je stub s náhodným safety code
- **Sloučeno z:** D6b-01, X2-04 · **Doména:** 6b, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:1373-1441, 1468-1492`; `apchat/src/v2/apchat_c_v2.cpp:2063-2086`
- **Scénář:** `invite_create` safety code nevrací, klient dosadí `randomHex(32)`; při selhání vyrobí falešnou relaci s QR `apchat://pair/v2?fp=<random>`. `verifyInviteCode` posílá jen kód, opět náhoda. `completePairing` nevolá `invite_accept` ani `invite_done`, jen `upsert_contact` s `user_fp = safetyCode`. Obě strany porovnávají dvě nezávislá náhodná čísla. Zmírnění: `key_verified` se neposílá.
- **Dopad na invariant:** Stejně jako C-03: ověření identity je divadlo, kontakt má vymyšlený otisk a žádné klíče.
- **Oprava:** Tok `invite_create` → `invite_fetch` → `invite_accept` → `invite_done`, kód jen z jádra, smazat `randomHex` fallbacky, `user_fp` z `peer_user_fp`.
- **Regresní test:** Dva `LiveAPChatCoreAdapter` nad skutečným jádrem: shodný kód z jádra a skutečné `user_fp`; selhání `invite_create` nevrátí relaci.

#### C-05 · Enclave Escape: klíč trezoru je jen PBKDF2(PIN); Android `:totp` sdílí UID, soubory i Keystore s hlavním procesem
- **Sloučeno z:** D4-01, D6a-03 · **Doména:** 4, 6a · **Stav:** CONFIRMED (offline dešifrování nespuštěno; čas KDF 0,07 s/pokus změřen, odhad GPU neověřen)
- **Cesta:** `apchat/src/totp/totp.cpp:480-514, 1258-1262`; `apchat/src/totp/totp_c.cpp:438-443`; `apchat/clients/android/app/src/main/AndroidManifest.xml:46-48, 61-65`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpKeystoreKeyPort.kt:32-39, 161-175`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpEnclaveService.kt:175-176`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/TotpVaultScreen.kt:100-110`; `apchat/include/apchat/totp/totp.h:28-31`
- **Scénář:** AEAD klíč seedů je `derivePinKey(pin, salt, iter)`; key port vstupuje jen do `backoff_mac`. Salt, nonce a iterace jsou v hlavičce souboru. RCE v hlavním procesu (třída 2) přečte `filesDir/totp/vault.aptotp` (stejné UID, `isolatedProcess="false"`), KEK použije přímo (bez `setUserAuthenticationRequired`), kontrolu jména procesu obejde nativním kódem a 10^6 PINů (gesto 3×3 ještě méně) projde offline. Režim `createWithHardwareKey` existuje jen v C++ testech.
- **Dopad na invariant:** Přímé porušení §1: kompromitace přístupové vrstvy vede k vytěžení TOTP seedů v telefonu. STOP-SHIP.
- **Oprava:** `K = HKDF(PBKDF2(PIN) || HW_unwrap(wrapped_random_key))` s neexportovatelným HW klíčem vázaným na autentizaci uživatele; na Androidu samostatné UID/APK nebo KEK s per-use autentizací a `setUnlockedDeviceRequired`; čítač pokusů v HW; delší tajemství, Argon2id.
- **Regresní test:** Kopie vault souboru bez key portu nejde dešifrovat ani správným PINem. Instrumentační test: hlavní proces neotevře `filesDir/totp` ani nepoužije alias `ap.apchat.totp.vault.keyport.kek`.

#### C-06 · Apple (iOS i macOS SwiftUI): TOTP trezor běží v procesu chatu a sítě; UI tvrdí neexistující „TotpXPC“
- **Sloučeno z:** GATE-01, D4-02, D6b-02, X2-19 (část Apple) · **Doména:** 4, 6b, X2, G4 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/apple/Package.swift:113-118`; `apchat/clients/apple/Sources/APChatApp/APChatApp.swift:120-145`; `apchat/clients/apple/Sources/APLayouts/APChatRootView.swift:839`; `apchat/clients/apple/Sources/APLayouts/TotpVaultView.swift:91`; `apchat/clients/apple/Sources/APTotpContract/TotpEnclavePort.swift:4-8`
- **Scénář:** `APChatApp` linkuje `libapchat_v2` i `libapchat_totp` (`otool -L` potvrzuje). Žádný XPC ani extension target (grep `NSXPC|xpc_` = 0). RCE v parseru má po odemčení seedy v adresním prostoru, může volat `apchat_totp_export_*` (tichý export), odposlechnout PIN a přečíst KEK (generic-password bez access control). UI uvádí „Izolovaný port (TotpXPC / Secure Enclave)“ a „0 síťových oprávnění“.
- **Dopad na invariant:** Přímé porušení na iOS (jediný iOS klient). macOS SwiftUI je po b8ea795 sekundární klient vedle C++ desktopu.
- **Oprava:** macOS: sandboxovaná XPC služba bez sítě s vlastní keychain access group. iOS: app extension/samostatná aplikace, nebo KEK vázaný na Secure Enclave s `.biometryCurrentSet` a výslovně přepsaný threat model. Nepravdivé texty odstranit ihned.
- **Regresní test:** `otool -L` hlavní binárky bez `libapchat_totp`; XPC služba odmítne klienta s jiným Team ID a nemá síťové entitlements.

#### C-07 · Desktop (Windows/macOS/Linux): master klíč DB i klíče zařízení jsou softwarové soubory
- **Sloučeno z:** D6c-01, D1-01, D3-06, D5-01, X2-11 · **Doména:** 1, 3, 5, 6c, X2 · **Stav:** CONFIRMED
- **Rozpětí priority:** D6c Critical; D1, D3, D5, X2 High (argument: invariant je formulován pro telefon). Zvolena vyšší hodnota: přímé porušení §2.4 (softwarové fallback klíče v produkci) a únik klíčů při lokálním přístupu.
- **Cesta:** `apchat/app/chat_gui_app.cpp:78-108, 139-148`; `apchat/src/v2/ithaca_transport.cpp:59-128`; `apchat/src/v2/apchat_c_v2.cpp:976-984`; `apssh/clients/cli/main.cpp:738-742`; `deps/ithaca-lib/src/ap/profile/profile.cpp:85-95`; `deps/ithaca-lib/src/crypto/software_device_keys.cpp:71-72`
- **Scénář:** `apchat_v2.master_key` (32 B plaintext) leží vedle `v2.store`; `ap.device_keys`/`apchat_v2.device_keys` obsahují oba P-256 skaláry nešifrovaně (magic + verze + memcpy + CRC32, 0600). `apssh status` vypisuje `keys: software`. Grep NCrypt/DPAPI/Keychain/SecKey/libsecret v desktopovém kódu = 0. Kopie profilu (malware téhož uživatele, záloha, disk bez šifrování) = dešifrovaná historie a klon identity zařízení. C ABI při `hw_keys == NULL` tiše přechází na softwarové klíče.
- **Dopad na invariant:** Telefonní enkláva nedotčena. Na desktopu nedrží „nedotknutelnost lokálních dat a HW klíčů“ proti třídě 2 ani 4.
- **Oprava:** Desktopové adaptéry `crypto::DeviceKeys` (Windows NCrypt Platform Crypto Provider s rozlišením `NTE_BAD_KEYSET`; macOS Secure Enclave/Keychain; Linux TPM2/Secret Service); master klíč obalit HW klíčem nebo DPAPI/Keychain; softwarový fallback jen explicitním příznakem s varováním v UI.
- **Regresní test:** Po `prepareChatGuiRuntime` v profilu není 32B klíč v plaintextu ani serializované klíče; `apchat_v2_open` bez `hw_keys` a bez `allow_software_keys` selže; `apssh status` v produkci nehlásí `keys: software`.

#### C-08 · Desktop TOTP helper bez OS izolace: stejný uživatel, souborový KEK, bez AppContainer/Named Pipe/hardened runtime
- **Sloučeno z:** D6c-02, GATE-02, GATE-07, D4-03, X1-05, X2-19 (část desktop) · **Doména:** 4, 6c, X1, X2, G4, G7 · **Stav:** CONFIRMED (injekce `DYLD_INSERT_LIBRARIES`/ptrace nespouštěna)
- **Rozpětí priority:** D6c Critical; GATE, D4, X1, X2 High. Zvolena vyšší hodnota; jde o desktopovou větev C-05.
- **Cesta:** `apchat/app/chat_gui_app.cpp:327-359`; `apchat/app/totp_helper_main.cpp:14-65`; `apchat/app/totp_helper_app.cpp:108-118`; `apchat/src/totp/totp.cpp:241-247, 304-368, 1083-1088`; `relay/deploy/build-windows-client.ps1:221`; `build-apchat.ps1:50`; `tools/build/common.sh:289`
- **Scénář:** Helper je podproces spuštěný přes `ithaca::process`, dědí prostředí, používá výchozí `FileKeyPort` (`<vault>.keyport` s KEK a epochou vedle trezoru). Žádný sandbox, `PR_SET_DUMPABLE`, `PT_DENY_ATTACH`, mitigation policy (grep = 0); `codesign` flags `0x20002` (adhoc, bez runtime). Kompromitovaný `apchat` přečte vault + keyport a láme PIN offline, přepočítá si `backoff_mac`, přečte paměť odemčeného helperu, nebo ho spustí s vlastním `ITHACA_CONFIG_DIR`/`--vault`. Smazaný `APChat.TotpHelper` (AppContainer, pipe s ACL) nemá náhradu. Windows build nekontroluje importy `ws2_32`/`winhttp` ani nepodepisuje; `build-apchat.ps1:50` tiskne „0 síťových symbolů“ bez měření.
- **Dopad na invariant:** Enclave Escape Test na desktopu selhává; „fyzicky izolovaná enkláva“ existuje jen link-time.
- **Oprava:** Windows AppContainer/LPAC + TPM/DPAPI-NG klíč s PIN-gatingem; macOS hardened runtime, sandbox bez sítě, Keychain access group jen pro helper; Linux seccomp/landlock, `PR_SET_DUMPABLE=0`, TPM2/Secret Service; čisté prostředí a absolutní cesta; odmítnout `FileKeyPort` v Release. Windows CI s `dumpbin /imports` denylistem a `signtool`.
- **Regresní test:** `codesign -dv` obsahuje `runtime`; helper v Release odmítne FileKeyPort; Windows: `TokenIsAppContainer`, `OpenProcess(PROCESS_VM_READ)` z hlavního procesu selže; Pester test importů.

#### C-09 · apssh Android: při chybě startu se tiše nasadí simulované jádro `FallbackApsshCoreAdapter`
- **Sloučeno z:** X1-02, D6a-05 · **Doména:** 6a, X1 · **Stav:** CONFIRMED
- **Rozpětí priority:** X1 Critical; D6a High (spouštěč je vzácný). Zvolena vyšší hodnota (stub nahrazující živé jádro a HW klíče, §2.4).
- **Cesta:** `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/ApsshApp.kt:237-243`; `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/LiveApsshCoreAdapter.kt:463-563, 760-793`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:83-90`
- **Scénář:** `catch (UnsatisfiedLinkError)` i `catch (Throwable)` vrací in-memory simulaci ze `src/main`: `connect()` vrací `AP_OK` bez sítě, registrace „proběhne“, `execRemoteCommand` vrací úspěch s výstupem `ok`, `key_store = "fallback_jvm_test"`. `isNativeCore` UI nečte. Spouštěč: poškozená/chybějící `.so`, chyba balení (x86_64 zařízení je slabý spouštěč, APK se tam nenainstaluje). APChat při stejném selhání nastaví `corePort=null` bez chybové obrazovky. Vyvráceno: větve `totpEnclave==null` v `TotpVaultScreen` jsou v produkci nedosažitelné.
- **Dopad na invariant:** Tajemství neunikají (nic se nepřipojí). UI falešně deklaruje ověřený pin, registraci a provedený vzdálený příkaz.
- **Oprava:** Fallback a `*ForTests` přesunout do `src/test`; při selhání fail-closed obrazovka; chytat jen `UnsatisfiedLinkError`.
- **Regresní test:** S vyhazujícím konstruktorem Live adaptéru je vidět fail-closed obrazovka a `connected == false`; release varianta neobsahuje třídu `FallbackApsshCoreAdapter`.

### 2.2 High

#### H-01 · Zero-TOFU je jen opt-in
- **Sloučeno z:** D1-02 · **Doména:** 1 · **Stav:** CONFIRMED (tvrzení o řízení invite/device_add útočníkem neověřeno; apchat Android neověřen)
- **Cesta:** `deps/ithaca-lib/include/ithaca/ap/device/device.h:390`; `deps/ithaca-lib/src/ap/device/device.cpp:1083-1086, 1120`; `deps/ithaca-lib/src/ap/profile/profile.cpp:646-665`; `apchat/src/v2/apchat_c_v2.cpp:1062-1071`; `apssh/clients/gui/controller.cpp:505`
- **Scénář:** `require_service_key_pin = false`; bez pinu se při prvním `connect()` připne klíč z HTTPS odpovědi compat. apchat C ABI bere pin jako volitelný, desktop apchat a obě CLI ho nenastavují vůbec, apssh GUI volitelně. Útočník s DNS + TLS certifikátem podvrhne vlastní X25519 klíč a natrvalo terminuje řídicí kanál (metadata, registrace, TOTP kód registrace). Příznak zapínají jen apssh Android a iOS.
- **Dopad na invariant:** Lokální data a HW klíče nedotčeny; padá autentizace brány při prvním kontaktu.
- **Oprava:** Výchozí `true`, TOFU jen explicitním `allow_tofu`; pin povinný v C ABI a v průvodcích desktop GUI/CLI.
- **Regresní test:** `Device::connect()` bez pinu vrací InvalidArgument a profil bez `service_key`; C ABI odmítne konfiguraci bez `primary_service_key_hex`.

#### H-02 · Pozvánky používají klíč zařízení jako „user key“ (fallback SignedDeviceList)
- **Sloučeno z:** D3-03 · **Doména:** 3 · **Stav:** CONFIRMED
- **Cesta:** `apchat/src/v2/service.cpp:1258, 2276-2351, 2372-2385`; `apchat/src/v2/apchat_c_v2.cpp:984-991, 2063-2076, 2166-2181`
- **Scénář:** `setSelfIdentity` nemá volajícího a klienti neposílají `signed_device_list_hex`, takže vždy běží `buildFallbackSelfSignedDeviceList`. Kontakt zná jediné zařízení; další zařízení účtu odmítne; po výměně telefonu se změní `user_fp`, konverzace i safety kódy. `pumpSessionInbound` by navíc předával `peerAccountFp()` z relaye, který neodpovídá uloženému otisku.
- **Dopad na invariant:** Nesplněn požadavek „reálný user_public_key a ověřený SignedDeviceList“; data neuniknou.
- **Oprava:** Po registraci načíst skutečný user key a SDL z `Device`, volat `setSelfIdentity`, fallback zakázat u registrovaného účtu, distribuovat SDL při změně.
- **Regresní test:** Účet se dvěma zařízeními: pozvánka z D1 vytvoří u protistrany `contact_devices` pro D1 i D2; zpráva z D2 projde dispatcherem.

#### H-03 · Migrace A→B nepřenáší identitu účtu ani relay piny
- **Sloučeno z:** D3-04 · **Doména:** 3 · **Stav:** CONFIRMED
- **Cesta:** `apchat/src/v2/apchat_c_v2.cpp:1746-1757, 1797-1799`; `apchat/src/v2/migration.cpp:1627-1769`; `apchat/app/chat_gui_app.cpp:1114, 1127`
- **Scénář:** Export plní jen `user_fp`, relaye, nastavení a pin; import použije pouze `primary_relay`, zbytek smaže. B má jiný `self_user_fp`, importované 1:1 konverzace neodpovídají, pin se získává znovu (TOFU). `MigrationPskChannel` volají jen testy.
- **Dopad na invariant:** Záloha zůstává šifrovaná; ztráta kontinuity identity a opětovné TOFU.
- **Oprava:** Přenést identitu (nebo stavět na device-add + SDL), při importu aplikovat piny a `setSelfIdentity`, P2P kanál vystavit nebo odstranit.
- **Regresní test:** Export na A, import na čisté B: shodný `user_fp` a pin; zpráva od kontaktu dorazí do původní konverzace.

#### H-04 · `wipeDevice()` může skončit před crypto-shredem DB a blobů
- **Sloučeno z:** D3-05 · **Doména:** 3 · **Stav:** CONFIRMED (mechanismus upřesněn verifikací)
- **Cesta:** `apchat/src/v2/service.cpp:1207-1228`; `apchat/src/v2/ithaca_transport.cpp:311-320`; `apchat/src/v2/apchat_c_v2.cpp:164-175`; `apchat/clients/android/app/src/main/cpp/apchat_jni.cpp:446-461`
- **Scénář:** Původní scénář „druhé volání selže“ neplatí. Živé jsou dvě cesty: (a) bez transportu (Android, viz C-02) volá mazání klíčů služba a při `AP_DEVICE` z JNI udělá `return` před shredem DB a `blobs/`; (b) s transportem se první chyba zahodí (`(void)`), wipe hlásí úspěch, i když HW klíče zůstaly.
- **Dopad na invariant:** Krok runbooku „kryptografický wipe“ může tiše selhat; šifrovaná historie zůstane na zařízení s platným `master_key`.
- **Oprava:** Nejdřív shred store/blobů, klíče potom; chyby sbírat a vrátit na konci; `NotFound` = úspěch; kontrakt pro smazání `master_key` klientem.
- **Regresní test:** `delete_keys` vracející `AP_IO`: po wipe neexistuje `apchat_v2.db`, journal ani `blobs/`.

#### H-05 · Hovory jsou jen signalizační automat; `NoiseDatagramLink` nemá produkčního volajícího
- **Sloučeno z:** D3-07, D6b-10, X2-07, D1-09 (Medium) · **Doména:** 1, 3, 6b, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/src/v2/service.cpp:519, 3186-3201`; `apchat/src/v2/call.cpp:370-437, 665, 1063-1065`; `apchat/src/v2/ithaca_transport.cpp:452-481`; `apchat/include/apchat/v2/call.h:124-186`; `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:1506-1546, 1588-1593`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/SettingsScreen.kt:296-300`
- **Scénář:** `CallEngine` bez `PlatformCallPort`, žádná událost hovoru, jediný kodek `PcmPassThroughCodec`, C ABI bez audio API. Android bez `RECORD_AUDIO` a bez `call_accept`; Apple bez `NSMicrophoneUsageDescription`, „mute“ je lokální příznak, při selhání vrací vymyšlený `APActiveCall`. Desktop hovory nemá. Komentář `apchat/src/v2/call.cpp:665` o autentizaci vrstvou NoiseDatagramLink neodpovídá produkci; nastavení tvrdí „Opus“.
- **Dopad na invariant:** Žádný; produkční stub viditelný v UI.
- **Oprava:** Hovory z v1.0 odstranit (UI i C ABI `call_*`), nebo dodat celý řetězec (Opus, media API, audio I/O, CallKit/foreground service, datagram linka). Před zapojením vyřešit L-02.
- **Regresní test:** E2E: po `call_accept` projde šifrovaný audio datagram oběma směry přes `createCallDatagramLink`.

#### H-06 · Push probuzení je nepropojený stub; žádné notifikace ani běh na pozadí na žádné platformě
- **Sloučeno z:** D2-01, D6a-08, X2-08, D6b-16 (Medium) · **Doména:** 2, 6a, 6b, X2 · **Stav:** CONFIRMED (riziko `0xdead10cc` jen věrohodné)
- **Cesta:** `relay/ap_relay/app.py:127`; `relay/ap_relay/connect.py:75-76`; `relay/ap_relay/control.py:184-208`; `relay/ap_relay/push.py:36-51`; `apchat/clients/android/app/src/main/AndroidManifest.xml:6, 27-37`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:166-180`; `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:525-542`
- **Scénář:** `serve()` volá `build_context` bez `push=`, `ctx.push` je None; žádný příkaz registrace tokenu; jediná brána `MemoryPushGateway`. Klienti mají `onPushWake` bez volajícího, žádné FCM/APNs/PushKit, NotificationManager, UNUserNotificationCenter, BGTask ani `NWPathMonitor`. Android jádro žije v Activity a zavírá se v `onDestroy`. D2 původně Critical; sníženo, protože v produkci neběží mock a dopad na invariant je nulový. Protokol (ř. 44, 66, 148) s pushem počítá: je-li v rozsahu vydání, je blokující.
- **Dopad na invariant:** Žádný únik (payload `{ap_wake, urgency}`).
- **Oprava:** Dokončit (brána APNs/FCM, příkaz registrace tokenu vázaný na `session.device_id`, klientská část, notifikační kanály, jádro mimo Activity), nebo push výslovně vyjmout a kód odstranit; do té doby skrýt nastavení notifikací.
- **Regresní test:** `open_session` na offline zařízení s tokenem zavolá bránu; token smí registrovat jen přihlášené zařízení; Android: `message_added` na pozadí vytvoří notifikaci.

#### H-07 · Brána distribuuje klienty bez podpisu vydavatele
- **Sloučeno z:** D2-02 · **Doména:** 2 · **Stav:** CONFIRMED
- **Cesta:** `relay/ap_relay/home_page.py:153-173`; `relay/ap_relay/downloads.py:111-156`; `relay/ap_relay/translations/en.json:69-73, 97-105`; `relay/ap_relay/templates/home.html:191`
- **Scénář:** SHA-256 na stránce pochází ze stejného serveru jako soubor. Útočník třídy 1 nahradí soubor i manifest a nová instalace dostane trojanizovaného klienta. Stránka to sama vede jako TODO.
- **Dopad na invariant:** Kompromitace relaye vede přes distribuci k porušení invariantu u nových instalací.
- **Oprava:** Podpis mimo server (minisign/`ssh-keygen -Y`), `.sig`, otisk mimo relay; Authenticode, notarizace, otisk APK certifikátu.
- **Regresní test:** Balení selže bez platného podpisu proti připnutému klíči; `downloads.load` nenabídne soubor bez `.sig`.

#### H-08 · Android: žádný reprodukovatelný build ani APK; distribuce z GW není zapojena
- **Sloučeno z:** GATE-05, G9-01, D2-07 (Medium), D6a-18 (Low) · **Doména:** 2, 6a, G5, G9 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/android/app/build.gradle.kts:40-66`; `apssh/clients/android/app/build.gradle.kts:39, 59-60`; `relay/ap_relay/downloads.py:52, 374-431`; `relay/deploy/container-build-ap-relay.sh:81-85`; `build-relay.sh:309-331`; `apchat/clients/android/app/src/main/cpp/CMakeLists.txt:55-68`
- **Scénář:** Chybí `gradlew` (verze Gradle nepřipnutá; AGP 8.7.2 a Kotlin 2.0.21 připnuté jsou), žádný skript nevolá `assembleRelease`/`apksigner`, v repu není žádné `.apk`. Release bez `AP_KEYSTORE_*` vyrobí nepodepsaný APK. `take_android` chybějící APK přeskočí a přítomný bez metadat převezme bez ověření podpisu a commitu. `/download/*-android.apk` vrací 404. Brána nedistribuuje macOS ani iOS (iOS z relaye ani nelze).
- **Dopad na invariant:** Distribuční řetězec telefonu není ověřitelný.
- **Oprava:** Gradle wrapper s `distributionSha256Sum`, `build-android.sh` (testy, assembleRelease, `apksigner verify`, `readelf -d`), selhání release bez keystore, `take_android` s povinnými metadaty a připnutým otiskem certifikátu, `build-all prod` selže bez obou APK; macOS kanál nebo informace na stránce.
- **Regresní test:** pytest `take_android` (bez metadat → `PackageError`); CI `./gradlew assembleRelease` bez keystore selže; smoke test obou `/download/*.apk` = 200 se shodným SHA-256.

#### H-09 · Git historie obsahuje reálné produkční hostnamy provozovatele
- **Sloučeno z:** G8-01 · **Doména:** G8 · **Stav:** UNVERIFIED (nález brány, bez samostatné verifikace)
- **Cesta:** historie, commity `82bbb29` až `69abfe9` (13 commitů; `docs/architektura.html`, `docs/spec/design.md`, `docs/superpowers/specs/2026-12-10-apssh-design.md`, `docs/archive/2026-12-10-apssh-design-v7.md`)
- **Scénář:** `git log -p --all` vrací 30× `relay.<domena>`, 14× `mail.<domena>`, 10× SSH subsystem `@<domena>` a cestu na poštovním serveru; dosažitelné z `main` i `origin/main`. Aktuální strom je čistý (doména zůstává jen jako Android `applicationId`).
- **Dopad na invariant:** Žádný; porušuje pravidlo 2.5 a bránu G8.
- **Oprava:** `git filter-repo --replace-text` a force-push všech větví, nebo publikace jako squash bez historie.
- **Regresní test:** CI grep hostnamů nad `git log -p --all` a `git ls-files` vrací 0.

#### H-10 · Neatomický zápis trezoru a epochy může trezor trvale zablokovat
- **Sloučeno z:** D4-04 · **Doména:** 4 · **Stav:** CONFIRMED (návratové kódy PoC nereprodukovány verifikátorem)
- **Cesta:** `apchat/src/totp/totp.cpp:1240-1248, 1279-1284, 1483-1513`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpKeystoreKeyPort.kt:109-121`
- **Scénář:** Soubor se zapíše s MAC nad epochou N+1 a teprve pak `writeEpoch(N+1)`. Pád/zabití procesu mezi kroky ponechá epochu N; odemčení vyžaduje přesnou shodu a správný PIN navždy selže. Okno se otevírá při každém uložení i chybném PINu.
- **Dopad na invariant:** Nevratná ztráta všech 2FA seedů bez zásahu útočníka.
- **Oprava:** Při ověření přijmout N i N+1 a epochu dorovnat, nebo epochu a MAC držet v jednom atomickém souboru.
- **Regresní test:** Key port, jehož `writeEpoch` selže jednou po `save()` a jednou po chybném PINu: správný PIN uspěje, rollback dál selže.

#### H-11 · Produkční helper přijímá `--screenshot`/`--frames` a `ITHACA_SCREENSHOT*`; obsahuje `*ForTest` symboly
- **Sloučeno z:** D6c-03, GATE-09 (Medium) · **Doména:** 6c, G4 · **Stav:** CONFIRMED (staticky; nespouštěno)
- **Cesta:** `deps/ithaca-lib/src/gui/app_host.cpp:587-600, 751-756, 832-855`; `apchat/app/totp_helper_main.cpp:31-33, 58-64`; `apchat/app/totp_helper_app.h:81-87`
- **Scénář:** `runApp` bez build guardu zpracuje hooky; snímek jde z vlastního render targetu mimo `WDA_EXCLUDEFROMCAPTURE`/`NSWindowSharingNone`. Kompromitovaný `apchat` helper spouští a nastaví mu prostředí; po odemčení skončí na disku PNG s kódy nebo QR exportu. V dist binárce 8 symbolů `*ForTest`.
- **Dopad na invariant:** Únik TOTP kódů a exportního materiálu bez znalosti PINu.
- **Oprava:** Hooky jen pod kompilačním přepínačem vypnutým v Release; allowlist argumentů helperu; čisté prostředí; `*ForTest` pod `#ifdef`.
- **Regresní test:** `apchat-totp-helper --screenshot x.png` skončí chybou a soubor nevznikne (i přes env); `nm` Release bez `ForTest`.

#### H-12 · Nekompatibilní formáty QR pozvánky; Apple skener nepřečte ani vlastní QR; desktop bez skeneru; mrtvý R2 QR
- **Sloučeno z:** X2-05, D6b-08, D6c-05 · **Doména:** 6b, 6c, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/app/chat_gui_app.cpp:246-252, 321-323, 832-837, 862-865`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:1427, 1930-1941`; `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:1381, 1412-1424`; `apchat/clients/apple/Sources/APLayouts/ContactsView.swift:780-788`; `apchat/src/v2/invite.cpp:158-176`; `deps/ithaca-lib/cmake/ThirdParty.cmake:139`
- **Scénář:** Desktop `apchat://invite/2?code=…&handle=…`, Android `apchat://invite/v2/<kód>`, Apple `apchat://pair/v2?code=…`. Apple předá celé URL do `invite_verify`, `parseInviteCode` ho odmítne. Desktop má `SDL_CAMERA OFF`, vyžaduje ruční kopírování hex `box_a`/`box_b`; JSON `apchat-pair-r2` nikdo neparsuje. Desktop GUI dále nemá přílohy, hovory, biometrii ani průvodce migrací.
- **Dopad na invariant:** Žádný přímý; funkční rozbití QR párování a dead stub.
- **Oprava:** Jeden kanonický formát a jeden parser v jádře přes C ABI; křížové testovací vektory; QR dekodér nebo import z obrázku na desktopu; R2 QR dokončit nebo odstranit.
- **Regresní test:** QR z každé platformy projde parserem všech ostatních.

#### H-13 · Desktop helper ani chat nemají auto-lock
- **Sloučeno z:** D6c-06, D4-08 (Medium) · **Doména:** 4, 6c · **Stav:** CONFIRMED
- **Cesta:** `apchat/app/totp_helper_app.cpp:311, 400-410, 434-444`; `apchat/app/chat_gui_app.cpp:128-153, 446-459`
- **Scénář:** Žádný časovač nečinnosti ani reakce na ztrátu fokusu, zámek relace či uspání. Odemčený helper ukazuje živé kódy a umožní export `.aptotp`/Multi-QR bez opětovného PINu. Android zamyká v `onStop`, Apple po 90 s.
- **Dopad na invariant:** Fyzický útočník u odemčené stanice získá kódy i export seedů.
- **Oprava:** 90s idle lock, zámek při zamčení relace/minimalizaci, PIN před exportem.
- **Regresní test:** Headless: po 91 s bez vstupu `isVaultUnlocked() == false`.

#### H-14 · Android: wake callback se registruje před otevřením jádra, tedy nikdy
- **Sloučeno z:** D6a-04 · **Doména:** 6a · **Stav:** CONFIRMED (dopad nyní zakrytý C-02)
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:99-119`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/LiveAPChatCoreAdapter.kt:56-58`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:509-553`
- **Scénář:** `setWakeCallback` při `handle==0` vrací -1, hodnota se zahodí, `initializeCore` znovu neregistruje. `onCoreWake`/`drainEvents` se nezavolají. Jednotkový test používá fake port vracející 0.
- **Dopad na invariant:** Živé napojení ViewModelu na události jádra nefunguje.
- **Oprava:** Registrovat po `openWithHardwareKeys`, kontrolovat návratový kód, po `start()` vyprázdnit frontu.
- **Regresní test:** Fake port vracející -1 před `open`: po `initializeCore` je callback zaregistrován a `message_added` se objeví ve stavu.

#### H-15 · Android: odvolání zařízení, výsledek wipe, záloha účtu a přepínač EXIF jsou kosmetické
- **Sloučeno z:** D6a-06, X2-10 · **Doména:** 6a, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:1894-1898, 1903-1916`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/SettingsScreen.kt:304-311, 413-419`
- **Scénář:** `revokeDevice` jen filtruje lokální seznam, intent se neodešle. `wipeDevice` ignoruje návratový kód a vždy hlásí úspěch. Karta zálohy je jen text. EXIF přepínač je lokální `remember`.
- **Dopad na invariant:** Selhání kroku incident response „okamžité revoke_device“; falešný pocit bezpečí.
- **Oprava:** Napojit na `revoke_device`, vyhodnotit výsledek wipe, zálohu napojit na `export_backup`/`import_backup` nebo odstranit, EXIF na `save_app_settings`.
- **Regresní test:** Při selhání `revoke_device` zařízení v seznamu zůstane; wipe s rc ≠ 0 neukáže úspěch.

#### H-16 · Android diagnostika a MITM banner visí na událostech, které jádro neemituje; C ABI zahazuje události zařízení
- **Sloučeno z:** D6a-07, X2-06 · **Doména:** 6a, X2 · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:613-684, 767-773, 1216-1241, 1885-1888`; `apchat/src/v2/service.cpp:466-479`; `apchat/src/v2/apchat_c_v2.cpp:785-850, 2117-2121`
- **Scénář:** Jádro emituje 9 typů událostí; Android čeká na `pin_mismatch_mitm`, `relay_failover`, `network_offline`, `call_*` a snapshot `gateway` nečte. MITM stav vzniká jen z textové klasifikace chyby a `registerDevice` ho nuluje. `InviteFetched`, `PairingCodeReady`, `DeviceAddRequested` zůstávají ve frontě zařízení (týká se i Apple).
- **Dopad na invariant:** MITM varování požadované protokolem se na Androidu spolehlivě neukáže.
- **Oprava:** Typované události (`gateway_changed`, `invite_updated` s box_a, `call_updated`, `pair_request`); Android na snapshot `gateway`; perzistentní MITM stav.
- **Regresní test:** Kontraktní test názvů událostí C ABI ↔ Kotlin; simulovaný pin mismatch vyvolá banner, který přežije restart.

#### H-17 · Apple klienta nelze postavit jako distribuovatelnou iOS ani macOS aplikaci
- **Sloučeno z:** D6b-03, X2-12 · **Doména:** 6b, X2 · **Stav:** CONFIRMED (chování SE bez entitlements a kompilace `#if os(iOS)` neověřeny během)
- **Cesta:** `apchat/clients/apple/Package.swift:9-39, 113-118`; `apchat/clients/apple/Sources/APChatApp/Info.plist:1-16`; `apssh/clients/apple/Package.swift:9-29, 82-86`
- **Scénář:** Žádný `.xcodeproj`, entitlements ani assets; `Info.plist` je v `exclude` (binárka bez `__info_plist`); linkování `unsafeFlags` s absolutním rpath do `build-apchat/lib`; knihovny jen macOS `minos 26.0`; žádný iOS slice. iOS větve kódu nikdy neprošly kompilátorem.
- **Dopad na invariant:** Nepřímý: vlastnosti závislé na podpisu a entitlements nejsou ověřené v žádném artefaktu.
- **Oprava:** App targety iOS/macOS, entitlements, podpis, notarizace, jádro jako XCFramework, CI `xcodebuild`.
- **Regresní test:** `xcodebuild archive` pro obě platformy; Info.plist obsahuje popisy oprávnění; žádný absolutní rpath.

#### H-18 · Apple průvodce R1/R2 polyká chyby jádra a odemkne First-Run bránu bez registrace
- **Sloučeno z:** D6b-04 · **Doména:** 6b · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/apple/Sources/APLayouts/DeviceRegistrationWizardView.swift:313-360`; `apchat/clients/apple/Sources/APCoreBridge/AppViewModel.swift:410-418`
- **Scénář:** Intenty přes `try?`, krok se posune vždy; `completeRegistration` nastaví `isRegistered` podle neprázdného `deviceIdSha256`. Špatný TOTP kód nebo pin mismatch skončí „úspěchem“; po restartu se průvodce vrátí.
- **Dopad na invariant:** Bez dopadu na klíče; falešný úspěch v bezpečnostním toku.
- **Oprava:** Propagovat chyby do `stepError`, podmínit `snap.registered == true`.
- **Regresní test:** `registerAccount` vyhazující `AP_VERIFICATION_FAILED`: průvodce zůstane na kroku 2.

#### H-19 · Apple: záloha `.aptotp` se vygeneruje a zahodí; import není z UI dosažitelný
- **Sloučeno z:** D6b-06 · **Doména:** 6b · **Stav:** CONFIRMED
- **Cesta:** `apchat/clients/apple/Sources/APLayouts/ZeroBrickMigrationWizardView.swift:47-61, 294-299`
- **Scénář:** Z `exportAptotp` se použije jen `blob.count`, nastaví se `backupPrepared = true` a zobrazí passphrase k záloze, která neexistuje. Žádný `fileExporter`/`fileImporter`. Ztrátu brzdí povinná shoda kódu ze zařízení B před wipe.
- **Dopad na invariant:** Dostupnost: záchranná cesta TOTP z runbooku na Apple neexistuje.
- **Oprava:** `fileExporter`/`fileImporter`, `backupPrepared` až po uložení.
- **Regresní test:** Po exportu existuje soubor, který `importAptotp` na čistém trezoru načte.

#### H-20 · Apple `wipeDevice()` nechává klíče v Keychainu a TOTP trezor na disku
- **Sloučeno z:** D6b-09 · **Doména:** 6b · **Stav:** CONFIRMED (jádro chat úložiště shreduje; High stojí na přeživším trezoru + KEK)
- **Cesta:** `apchat/clients/apple/Sources/APCoreBridge/AppViewModel.swift:393-405`; `apchat/clients/apple/Sources/APLayouts/ZeroBrickMigrationWizardView.swift:147-162`; `apchat/clients/apple/Sources/APTotpBridge/LiveTotpEnclaveAdapter.swift:802-810`; `apchat/src/totp/totp.cpp:1112-1132`
- **Scénář:** `executeSafeWipe` nevolá `resetVault()`; položky `…store.masterkey`, `…totp.keyport.kek`, `…epoch`, `…biometric.sep` přežijí wipe (na iOS i odinstalaci).
- **Dopad na invariant:** Prodej/krádež „vymazaného“ zařízení: trezor se seedy a jeho KEK zůstávají.
- **Oprava:** Smazat všechny čtyři položky, volat `resetVault()`, odstranit Application Support/APChat, detekce osiřelých položek po reinstalaci.
- **Regresní test:** Po wipe `SecItemCopyMatching` vrací `errSecItemNotFound` pro všechny služby a soubor trezoru neexistuje.

#### H-21 · Android APChat: UI běží nad optimistickým stavem a neplatná ID tiše nahrazuje hashem
- **Sloučeno z:** X1-03, X2-17 (Medium), X1-11 (Medium) · **Doména:** X1, X2 · **Stav:** CONFIRMED (duplicita po `message_added` nespouštěna)
- **Cesta:** `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:83-90`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:510-513, 1191-1196, 1382-1407, 1632-1664, 1693-1735, 1969-1978`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/APChatApp.kt:121`
- **Scénář:** S `corePort == null` `dispatchCoreIntentAsync` tiše skončí, ale stav UI už je změněn (zpráva „odeslána“, kontakt „přidán“). `normalizeOrDeriveHex` z jakéhokoli neplatného ID udělá SHA-256 (`removeContact("Karel")` maže hash jména). `createGroup` pošle jádru jen členy s klíčem délky 130. Mute natvrdo 8 h.
- **Dopad na invariant:** Bez dopadu na klíče; integrita toho, co uživatel považuje za odeslané; zesiluje C-03.
- **Oprava:** `CoreState {Starting, Ready, Failed}` s blokující obrazovkou; tok intent → výsledek → snapshot; typovaná ID s validací; odstranit odvozování hashů.
- **Regresní test:** `APChatViewModel(corePort = null).sendMessage()` nepřidá zprávu; `removeContact("neplatné")` neodešle intent.

### 2.3 Medium

Formát: **ID · název** (sloučeno z; doména; stav) — Cesta · Scénář · Dopad · Oprava · Test.

- **M-01 · `APSSH_TEST_ROOT_FILE` nepodmíněně v produkčním apchat** (D1-03, D6c-07, X1-04; D1/6c/X1; CONFIRMED) — Cesta: `apchat/app/chat_gui_app.cpp:162-169`; `apchat/app/main.cpp:455-463`; srovnání `apssh/clients/cli/main.cpp:743-753`. Scénář: proměnná prostředí nahradí TLS kořen, GUI bez varování; s TOFU (H-01) je TLS jedinou kotvou. Dopad: oslabení autentizace relaye na desktopu. Oprava: `APCHAT_ENABLE_TEST_HOOKS` (OFF), pole pro pin. Test: `strings` Release binárky bez `APSSH_TEST_ROOT_FILE`.
- **M-02 · Neshoda pinu na primáru zastaví runner místo přepnutí na sekundár** (D1-04; D1; CONFIRMED) — Cesta: `deps/ithaca-lib/src/ap/connection/control_connection.cpp:289-295, 326-329, 373-374`; `deps/ithaca-lib/src/ap/transport/link_runner.cpp:241`. Scénář: jedna podvržená odpověď na Noise NK zprávu způsobí horší výpadek než blokace. Dopad: jen dostupnost (fail-closed). Oprava: označit primár nedůvěryhodným a pokračovat `failover_.onConnectFailure`. Test: dva openery, očekává `ConnectedSecondary` + sticky mismatch.
- **M-03 · AccountLost z neautentizovaného tvrzení relaye zavře všechny relace** (D1-05; D1; CONFIRMED) — Cesta: `deps/ithaca-lib/src/ap/control/control_client.cpp:549`; `deps/ithaca-lib/src/ap/device/device.cpp:460-478, 519-529, 690-694`; `apssh/src/access/remote_access.cpp:264-270`. Scénář: relay vrátí `unregistered`/`bye revoked`; klient zavře i přímé P2P relace. Dopad: vzdálený DoS, vratný. Oprava: odvolání jen s podepsaným seznamem vyšší verze. Test: otevřená přímá Session přežije.
- **M-04 · Fronty událostí, čekající relace a vlákna bez stropu** (D1-06; D1; PLAUSIBLE, dosažitelnost OOM neověřena) — Cesta: `deps/ithaca-lib/src/ap/device/device.cpp:221, 286-289, 668-685`; `deps/ithaca-lib/src/ap/connection/control_connection.cpp:166-170, 232`; `deps/ithaca-lib/src/ap/device/route_share.cpp:313-340`. Scénář: relay zaplaví klienta notifikacemi. Dopad: dostupnost hlavního procesu. Oprava: stropy, `acceptsInput()`, limit vláken. Test: 100 000 notifikací bez `waitEvents`.
- **M-05 · Latentní: globální odchozí fronta bez adresáta** (D3-02; D3; CONFIRMED, nedosažitelné do opravy C-01) — Cesta: `apchat/include/apchat/v2/service.h:129-135`; `apchat/src/v2/service.cpp:821-841`; `apchat/src/v2/ithaca_transport.cpp:435-449`. Scénář: pump pošle rámec libovolné konverzace do předané relace. Dopad: po zapojení únik zpráv mezi kontakty. Oprava: fronty per cíl, kontrola členství. Test: `pumpSessionOutbound(session_B)` neodešle zprávu pro A.
- **M-06 · Worker vlákno jádra bez bariéry výjimek** (D3-10; D3; CONFIRMED, `bad_alloc` při 256 MiB neověřen) — Cesta: `apchat/src/v2/service.cpp:618-637, 652, 672, 692`; `apchat/src/v2/migration.cpp:378, 1414`. Scénář: `.apbackup` s `mem_kib=262144` nebo `temp_directory_path()` vyhodí výjimku mimo `guardedCall` → `std::terminate`. Dopad: DoS procesu. Oprava: try/catch v `workerLoop`, `nothrow`, `error_code`. Test: úloha s `bad_alloc` vrátí AP_INTERNAL.
- **M-07 · AeadVfs: neúplný koncový blok DB = trvalý `SQLITE_CORRUPT`** (D3-11; D3; PLAUSIBLE, fault-injection nespuštěn) — Cesta: `apchat/src/v2/vfs_aead.cpp:147-184, 212-217, 386-394`. Scénář: výpadek při rozšiřování souboru; selže i obnova z hot journalu. Dopad: ztráta přístupu k historii. Oprava: `floor(phys/4124)*4096`, oříznutí konce. Test: oříznout soubor o 1..4123 B s hot journalem.
- **M-08 · Velká MP4: hledání 4B vzorů v celém toku náhodně odmítá videa** (D3-12; D3; CONFIRMED) — Cesta: `apchat/src/v2/service.cpp:119-135, 290, 302-316`. Scénář: asi 14 % u 100 MiB; naopak `mdta/keys` lokace projde. Dopad: použitelnost a neúplná ochrana soukromí. Oprava: parsovat boxy, `mdat` přeskakovat. Test: 64 MiB MP4 s „loci“ v `mdat` projde.
- **M-09 · `appendMessage`: tři SUM skeny na zprávu; `listAllContactDevices()` na každý rámec** (D3-14; D3; CONFIRMED, benchmark neměřen) — Cesta: `apchat/src/v2/store.cpp:1009-1044`; `apchat/src/v2/service.cpp:2932-2939`. Scénář: lineární náklad na zprávu na jediném workeru. Dopad: CPU/baterie DoS. Oprava: inkrementální čítače, mapa v paměti. Test: O(1) vložení při 100 000 zprávách.
- **M-10 · Členství ve skupině bez souhlasu obchází `contact_remove` a vyčerpá 128 slotů oběti** (D2-04; D2; CONFIRMED) — Cesta: `relay/ap_relay/store.py:1022-1034, 1100-1108`; `relay/ap_relay/connect.py:60-66`; `relay/ap_relay/invites.py:217-224`. Scénář: odebraný kontakt dál otevírá relace přes `share_group` a čte přítomnost. Dopad: obtěžování, únik přítomnosti, DoS skupin. Oprava: dvoufázové členství, výpis a opuštění skupin. Test: po `contact_remove` vrací `open_session` `not_allowed`.
- **M-11 · Backoff na wall-clocku; C ABI bere čas od volajícího; selhání zápisu čítače ignorováno** (D4-05; D4; CONFIRMED, PoC nespuštěn verifikátorem) — Cesta: `apchat/src/totp/totp.cpp:1254, 1269-1271, 1282-1287`; `apchat/src/totp/totp_c.cpp:438-445`. Scénář: posun hodin přeskočí lockout; nezapisovatelný adresář = neomezené pokusy. Dopad: obejití ochrany PINu lokálně. Oprava: odstranit `now_ms` z ABI, oříznout lockout, zapsat čítač před KDF. Test: chybný pokus s nezapisovatelným souborem vrací Io.
- **M-12 · Binder `verifyCurrentCode` je orákulum bez rate limitu a pro průvodce nefunguje** (D4-06, D6a-09; D4/6a; CONFIRMED kód, proveditelnost 10^6 pokusů PLAUSIBLE) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpEnclaveService.kt:122-126, 396-411`; `apchat/src/totp/totp.cpp:1456-1467`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/DeviceRegistrationWizard.kt:367-398`. Scénář: prázdné ID porovnává proti všem položkám; legitimní použití selže, protože `onStop` trezor zamkne. Dopad: únik kódů (ne seedů). Oprava: odstranit z AIDL nebo limit 5/okno, zakázat prázdné ID. Test: 6. volání vrací false.
- **M-13 · Multi-QR: K_qr na stejné obrazovce jako rámce, PIN6 jen přes HKDF** (D4-07; D4; CONFIRMED) — Cesta: `apchat/src/totp/totp_export.cpp:628-641`; `apchat/clients/apple/Sources/APLayouts/QRCodeSupport.swift:168-173`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/MigrationWizardModal.kt:324`; `apchat/app/totp_helper_app.cpp:799-800`. Scénář: vizuální záznam obrazovky + 10^6 PINů ve zlomku sekundy. Dopad: únik seedů při migraci. Oprava: Argon2id, K_qr odděleným kanálem nebo ECDH. Test: odvození klíče trvá stovky ms.
- **M-14 · Apple key port: softwarový KEK v Keychainu a tichý souborový fallback v produkci** (D4-10, D6b-05; D4/6b; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APTotpBridge/LiveTotpEnclaveAdapter.swift:150-209, 287-328, 665-724`. Scénář: `errSecMissingEntitlement` → KEK v `<vault>.apple_kek`; spouštěčem je chybně podepsaný build. Dopad: integrita backoffu/rollbacku; porušení §2.4. Oprava: fail-closed, fallback za `#if DEBUG`, vazba na Secure Enclave. Test: při -34018 inicializace selže a `.apple_kek` nevznikne.
- **M-15 · Helper se hledá holým jménem přes PATH/CWD; selhání startu je tiché** (GATE-03, D6c-04, D4-09; 4/6c/G4; CONFIRMED) — Cesta: `apchat/app/main.cpp:981-999`; `apchat/app/chat_gui_app.cpp:328-353`; `deps/ithaca-lib/src/process/process_posix.cpp:305`; `deps/ithaca-lib/src/process/process_win.cpp:208`. Scénář: `argv0` bez adresáře → `posix_spawnp`/`CreateProcessW(nullptr,…)`; na Windows vyhraje sousední helper, pokud existuje. Dopad: phishing PINu. Oprava: cesta z OS (`GetModuleFileNameW`, `_NSGetExecutablePath`, `/proc/self/exe`), ověřit podpis, hlásit chybu. Test: falešný helper v PATH/CWD se nespustí.
- **M-16 · G6 projde naprázdno: `swift test` rc=0 při 0 testech** (GATE-04; G6; UNVERIFIED) — Cesta: `apchat/clients/apple/Package.swift:41-56`; `apssh/clients/apple/Package.swift:30-45`. Scénář: host s CommandLineTools nespustí žádný z 30 + 12 `@Test`. Dopad: neověřené Apple testy. Oprava: vyžadovat nenulový počet, `xcodebuild test`. Test: CI selže při `tests="0"`.
- **M-17 · Nedeterministické testy (ithaca-lib AP, `test_apchat_python`)** (GATE-06, D3-21; G1/G3/D3; CONFIRMED pro `test_apchat_python`, příčina neověřena) — Cesta: `deps/ithaca-lib/tests/ap/transport/test_link_runner.cpp:546-550`; `deps/ithaca-lib/python/tests/ap_api/test_device.py:506-510`; `apchat/python/tests/test_chat.py:80-83`; `apchat/CMakeLists.txt:471-475`. Scénář: selhání i samostatně (1 z 8); bod `connect_to` hned po `device_add_completed` může být reálný produktový závod. Dopad: snižuje důvěryhodnost G1/G3. Oprava: čekat na událost, `RUN_SERIAL`, `device_list_updated`. Test: `ctest --repeat until-fail:50 -j8`.
- **M-18 · Desktopová distribuce: bez podpisu, bundle, instalátoru; G7 bez náhrady** (D6c-16, GATE-08, D5-20; 5/6c/G7; CONFIRMED kromě D5-20 UNVERIFIED) — Cesta: `relay/deploy/build-windows-client.ps1:196-213, 246-250, 292-300`; `tools/build/common.ps1:252-265`; `tools/build/common.sh:263, 289`; `apssh/CMakeLists.txt:218-239`. Scénář: ZIP bez Authenticode, macOS binárky `minos 26.0` s adhoc podpisem bez `.app`, `Copy-DistFiles` tiše přeskočí chybějící artefakt. Dopad: nelze vynutit izolaci ani integritu. Oprava: nová G7 (MSVC CI, `dumpbin`), podpis, notarizace, MSIX/`.app`, `CMAKE_OSX_DEPLOYMENT_TARGET`. Test: `Get-AuthenticodeSignature == Valid`, `spctl --assess`.
- **M-19 · Odkazy na aplikační repozitář v README balíku a HTML dokumentech** (G8-02, D2-06, G8-03; 2/G8; CONFIRMED) — Rozpětí: G8-02 Medium, D2-06 a G8-03 Low. Cesta: `relay/deploy/client-readme.txt:17-18, 161`; `relay-deploy.html:337, 356`; `docs/architektura.html:165, 416, 1140, 1224`; `relay/tests/test_home_page.py:154, 158`. Scénář: webové stránky GW jsou čisté, ale stažený archiv nese URL a commit; odkaz plní LGPL-2.1 §6 pro libssh. Dopad: hygiena, nesoulad se zadáním. Oprava: vědomé rozhodnutí (úprava protokolu, nebo jiný způsob splnění LGPL). Test: žádný text v balíku neobsahuje URL aplikačního repa.
- **M-20 · Base image připnut na amd64-only digest** (G9-02; G9; UNVERIFIED) — Cesta: `relay/deploy/Containerfile.ap-relay:26, 187`. Scénář: na arm64 hostu emulace a OOM (2× zabit `cc1plus`); pin starší než aktuální tag. Dopad: reprodukovatelnost G9. Oprava: digest multi-arch indexu, minimální RAM. Test: `podman manifest inspect` vrací obě architektury.
- **M-21 · Hardening flagy Release se neaplikují na ithaca-lib ani mbedTLS** (D5-02; D5; CONFIRMED) — Cesta: `apssh/CMakeLists.txt:54, 76-87`; `build-apssh.sh:86`. Scénář: `add_subdirectory` před hardeningem; flag má 99 z 606 řádků FLAGS (507 ne; původní nález uváděl 593). Dopad: obrana do hloubky u kódu parsujícího síť. Oprava: přesunout blok před `add_subdirectory`. Test: žádný objekt Release bez `-fstack-protector-strong`.
- **M-22 · Grant zařízení v apssh nikdy nevyprší** (D5-04; D5; CONFIRMED) — Cesta: `apssh/src/ssh/access_control.cpp:22-30`; `apssh/src/ssh/ssh_server.cpp:88-95, 103-108`. Scénář: po jednom heslu projde každé další spojení metodou `none` do konce procesu. Dopad: kompromitace jednoho zařízení = exec na ostatních. Oprava: `grant_ttl_ms`, `grant_idle_ms`. Test: `hasGrant(t+ttl+1) == false`.
- **M-23 · Profil 0755, `ap.log` a `ap.json` 0644; `isPrivateFile` se nevolá** (D5-05; D5; CONFIRMED) — Cesta: `apssh/clients/cli/main.cpp:740-741`; `apssh/src/access/remote_access.cpp:223-231`; `deps/ithaca-lib/src/io/private_file.cpp:125`. Scénář: jiný lokální uživatel čte log a nastavení; host key s uvolněnými právy se použije. Dopad: porušení požadavku 0600 pro metadata. Oprava: 0700/0600, kontrola před načtením. Test: po `apssh status` žádné bity pro skupinu/ostatní.
- **M-24 · Windows: PowerShell přes `SearchPathW(nullptr, …)`** (D5-06; D5; CONFIRMED v kódu, na Windows netestováno) — Cesta: `apssh/src/ssh/command_runner.cpp:33-48, 136, 197`. Scénář: podstrčený `pwsh.exe` v CWD/PATH se spustí při prvním vzdáleném exec. Dopad: lokální eskalace na spuštění kódu. Oprava: jen absolutní důvěryhodné cesty, `SetSearchPathMode`. Test: falešný `pwsh.exe` v CWD se nepoužije.
- **M-25 · apssh GUI: „Uložit nastavení“ odpojí bránu a nepřipojí; `relay.example.test` se uloží jako relay** (D5-07; D5; CONFIRMED v kódu) — Cesta: `apssh/clients/gui/controller.cpp:522-524, 553-559`; `apssh/clients/gui/gui_app.cpp:82, 1143-1148`. Scénář: po každém uložení offline do ručního připojení. Dopad: UX, tichá nedostupnost služby. Oprava: odpojovat jen při změně, hint místo obsahu. Test: uložení beze změny zachová spojení.
- **M-26 · CLI bez obsluhy SIGINT/SIGTERM** (D5-09; D5; CONFIRMED v kódu, empiricky netestováno) — Cesta: `apssh/clients/cli/main.cpp:655-668, 1316, 1430-1434`; `deps/ithaca-lib/src/process/process_posix.cpp:289-294`. Scénář: Ctrl+C nechá běžet vzdálené exec potomky a terminál bez echa. Dopad: operátor nemá jistotu ukončení přístupu. Oprava: handler + řádné `shutdown()`, RAII termios. Test: SIGINT → `sleep 600` do 5 s neexistuje.
- **M-27 · Android: jádro vlastní Activity; chybí deep linky, sdílení a systémový vzhled** (D6a-10, X2-18; 6a/X2; CONFIRMED strukturálně, souběh open/free PLAUSIBLE) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:82-97, 106-119, 167-180`; `apchat/clients/android/app/src/main/AndroidManifest.xml:17, 28-36`; `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/ApsshApp.kt:245-261`; `apchat/clients/apple/Sources/APCoreBridge/AppViewModel.swift:142`. Scénář: otočení zničí jádro i stav průvodce; `otpauth://` ani pozvánka aplikaci neotevře; vzhled natvrdo tmavý. Dopad: UX, riziko druhého jádra nad stejným úložištěm. Oprava: `androidx.lifecycle.ViewModel`/Application, registrace schémat (`otpauth://` jen do `:totp`). Test: `ActivityScenario.recreate()` nezmění handle.
- **M-28 · Android master klíč DB: neatomický zápis, bez kontroly HW, String kopie** (D6a-11; 6a; CONFIRMED, scénář zčásti nadsazený) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:232-272, 282-296`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:521-525`. Scénář: zkrácený `master.wrap` = trvalé selhání startu; `getKey == null` přepíše alias. Dopad: Zero-Brick. Oprava: tmp + fsync + ATOMIC_MOVE, fail-closed při existující DB, AAD. Test: zkrácený wrap + existující DB vyhodí chybu bez přepisu.
- **M-29 · Keystore adaptéry: tichá regenerace identity, fallback jen na jednu výjimku** (D6a-12; 6a; CONFIRMED, chování StrongBoxu PLAUSIBLE) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/AndroidKeystoreAdapter.kt:191-228, 314-324`; `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/AndroidKeystoreDeviceKeys.kt:57-94, 134-140`. Scénář: chybějící alias → nový klíč a tichá změna `device_id`. Dopad: dostupnost. Oprava: generovat jen při registraci, rozšířit fallback. Test: `signDer` při chybějícím aliasu vyhodí výjimku.
- **M-30 · Android migrace A→B: wipe zničí chatovou identitu, `.aptotp` nejde exportovat** (D6a-13; 6a; CONFIRMED) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/MigrationWizardModal.kt:321-331, 421-426, 636-642, 732-751`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:148-159`. Scénář: export končí textem „balíček připraven“; wipe z Nastavení nechá TOTP aliasy a epochu. Dopad: Zero-Brick. Oprava: wipe až po potvrzeném importu, SAF, wipe přes `:totp`. Test: po wipe `containsAlias` = false.
- **M-31 · Kategorie chyby a MITM stav se určují hledáním podřetězců** (X1-09, D3-18, D6a-14; 3/6a/X1; CONFIRMED) — Cesta: `apchat/src/v2/apchat_c_v2.cpp:277-320`; `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/LiveApsshCoreAdapter.kt:918-924, 966-975, 1010`; `apchat/src/v2/store.cpp:1043`. Scénář: „author storage quota exceeded“ → `auth`; „requires a pinned service key“ nebo „ping timeout“ → `mitm`. Dopad: falešně pozitivní i negativní MITM diagnostika. Oprava: strukturovaný `ErrorDomain`/subcode. Test: tabulkový test kategorií.
- **M-32 · Android hlavní okno bez trvalého FLAG_SECURE; token do schránky bez příznaku citlivosti** (D6a-15; 6a; CONFIRMED) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/MainActivity.kt:220-226`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/ContactsScreen.kt:87-95`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/APChatApp.kt:525-528`. Scénář: konverzace v Recents a screenshotech; přepínání příznaku není počítané. Dopad: třída 4. Oprava: trvalý FLAG_SECURE jako APSSH, `EXTRA_IS_SENSITIVE`. Test: po `onCreate` má okno FLAG_SECURE.
- **M-33 · Apple QR skener je jednorázový** (D6b-07; 6b; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APLayouts/QRCodeSupport.swift:332-336, 370-384`; `apchat/clients/apple/Sources/APLayouts/TotpVaultView.swift:513-520`. Scénář: multi-QR import kamerou načte jeden rámec; po neplatném skenu mrtvý náhled. Dopad: dostupnost air-gapped migrace. Oprava: continuous režim, inkrementální assembler. Test: tři QR = tři `onScanned`.
- **M-34 · Apple biometrické odemčení je mrtvé** (D6b-11; 6b; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APTotpBridge/LiveTotpEnclaveAdapter.swift:22-32, 664-726`; `apchat/clients/apple/Sources/APLayouts/TotpVaultView.swift:95-106`. Scénář: `enrollBiometricUnlock` volá jen test; tlačítko vždy selže. Dopad: žádný negativní; mrtvý UI prvek. Oprava: enroll do portu a UI. Test: bez enrollu tlačítko není nabídnuto.
- **M-35 · Klamavá diagnostika: „připojeno“ bez transportu, pevná RTT a preview trasy v živém adaptéru apssh** (D6b-12, X1-12; 6b/X1; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:317, 975`; `apssh/clients/apple/Sources/APSSHCoreBridge/LiveAPSSHAdapter.swift:644-645, 738-753, 1172-1179`; `apssh/clients/apple/Sources/APSSHCoreBridge/CorePort.swift:986-1048`; `apssh/clients/apple/Sources/APSSHCoreBridge/AppViewModel.swift:39`. Scénář: `relay.example.test:443` jako připojený relay; RTT 10/32 ms konstanty; „direct RTT“ = `relayRtt × 0.28`. Dopad: zakrývá výpadek. Oprava: `.offline` bez transportu, hodnoty jen z jádra, zrušit výchozí Preview argument. Test: adaptér bez transportu vrací `.offline`.
- **M-36 · Keychain bez `kSecUseDataProtectionKeychain` a access group; master klíč jako String** (D6b-14; 6b; CONFIRMED, důsledky u adhoc buildu neověřeny) — Cesta: `apchat/clients/apple/Sources/APChatApp/APChatApp.swift:171-219`; `apchat/clients/apple/Sources/APTotpBridge/LiveTotpEnclaveAdapter.swift:152-180`. Scénář: na macOS login keychain s ACL podle podpisu; klíč DB po prvním odemčení dostupný i na zamčeném zařízení. Dopad: třída 4. Oprava: data-protection keychain, binární předání klíče. Test: grep v CI.
- **M-37 · KDF a export/import na UI vlákně (Apple i desktop)** (D6b-15, D6c-15; 6b/6c; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APTotpContract/TotpEnclavePort.swift:400-403, 472-512`; `apchat/app/totp_helper_app.cpp:488, 524, 685, 710`; `apchat/app/chat_gui_app.cpp:451-458, 1098-1131`. Scénář: zamrznutí okna; desktop navíc každou sekundu čte 100 zpráv. Dopad: UX, riziko zabití procesu uprostřed zálohy. Oprava: pracovní vlákno + indikátor. Test: `frame()` do 50 ms.
- **M-38 · Apple data nejsou vyloučena ze záloh; obnova končí neopravitelnou fail-closed obrazovkou** (D6b-17; 6b; CONFIRMED, výtka k třídě ochrany na iOS nadsazená) — Cesta: `apchat/clients/apple/Sources/APChatApp/APChatApp.swift:103-116, 164-169, 186-188`. Scénář: DB jde do zálohy, klíče `ThisDeviceOnly`; po obnově nový klíč a selhání. Dopad: dostupnost. Oprava: `isExcludedFromBackup`, recovery akce. Test: atribut po bootstrapu.
- **M-39 · Přerostlé soubory, preview adaptéry v produkčních modulech, testovací API v produkčních třídách** (X1-10, D6b-18, D6a-17, X2-20, D6c-20, D5-19; 5/6a/6b/6c/X1/X2; CONFIRMED, část tvrzení neověřena) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:1-2111`; `apchat/clients/apple/Sources/APCoreBridge/CorePort.swift:995`; `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift` (2260 ř.); `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/LiveApsshCoreAdapter.kt:1-1511`; `apchat/app/chat_gui_app.cpp:1-1260, 816`; `apssh/clients/cli/main.cpp` (1792 ř.); `apchat/src/v2/service.cpp` (3319 ř.). Scénář: port + modely + ViewModel + demo data v jednom souboru; produkční tlačítko volá `createInviteForTest`; `setGatewayStateOverride*` v Release. Dopad: nepřímý, umožnilo C-03 a C-09. Oprava: viz sekce 6. Test: `nm` Release bez `Preview*`/`Fallback*`/`*ForTest`.
- **M-40 · UI tvrdí zapnutou ochranu obrazovky, i když neběží; apssh ji má vypnutou a neukládá** (D6c-08, D4-14, D5-18; 4/5/6c; CONFIRMED, D4-14 bod b částečně vyvrácen) — Cesta: `apchat/app/totp_helper_app.cpp:303-304, 430-432, 668-670, 861`; `apchat/app/chat_gui_app.cpp:215-216`; `deps/ithaca-lib/src/gui/app_host.cpp:158-186`; `apssh/include/ithaca/apssh/gui/gui_app.h:264`; `apssh/clients/gui/gui_app.cpp:128-132, 1107-1116`. Scénář: Linux vždy false, Windows bez fallbacku `WDA_MONITOR`; fráze se sama kopíruje do schránky; tichý Multi-QR import; Android žádá frázi 8 znaků, jádro 12. Dopad: falešný pocit bezpečí. Oprava: zobrazovat skutečný stav, ukládat předvolbu, sjednotit délku. Test: headless stav checkboxu.
- **M-41 · Desktop: přijetí pozvánky uloží kontakt bez potvrzení safety code** (D6c-09; 6c; CONFIRMED) — Cesta: `apchat/app/chat_gui_app.cpp:839-851, 867-892`. Scénář: `acceptInvite` → kontakt rovnou uložen; `rejectInvite` se nevolá. Dopad: oslabená detekce MITM. Oprava: dvoufázový tok. Test: kontakt není `verified` před potvrzením.
- **M-42 · Citlivá schránka: příznaky až po zveřejnění, nemaže se při zavření** (D6c-10; 6c; CONFIRMED v kódu, závod neověřen během) — Cesta: `deps/ithaca-lib/src/gui/app_host.cpp:207-220, 311-343, 614, 719-729`; `apchat/app/chat_gui_app.cpp:876`. Scénář: clipboard history může obsah načíst v mezeře; `box_b` nechráněně. Dopad: únik kódů a passphrase (třída 4). Oprava: jeden blok `OpenClipboard`, vymazat v `close()`. Test: po `close()` prázdná schránka.
- **M-43 · HiDPI na Windows/Linuxu ignoruje display scale** (D6c-12; 6c; CONFIRMED v kódu) — Cesta: `deps/ithaca-lib/src/gui/app_host.cpp:416-417, 486, 522-524`. Scénář: drobné UI na 150–200 %. Dopad: čitelnost kódů. Oprava: `SDL_GetWindowDisplayScale`. Test: mock scale 1.5.
- **M-44 · Písma jen latinka** (D6c-13; 6c; CONFIRMED) — Cesta: `deps/ithaca-lib/src/gui/fonts.cpp:25-29, 61-62`. Scénář: cyrilice/CJK/emoji jako zástupné znaky, i u jmen zařízení při schvalování. Dopad: nečitelné identifikátory. Oprava: fallback font. Test: glyf U+0416.
- **M-45 · Helper: více instancí nad jedním trezorem, bool místo počítadla** (D6c-14, GATE-11; 6c/G4; CONFIRMED) — Cesta: `apchat/app/chat_gui_app.cpp:277-287, 327-359, 470-476`. Scénář: last-writer-wins, konflikt epoch, lživý indikátor, `terminate()` při zavření chatu. Dopad: dostupnost 2FA. Oprava: jedna instance, `FileLock`. Test: dvojí launch = jeden proces.
- **M-46 · Desktop apchat: First-Run není brána; inženýrské UI** (D6c-17, X2-14; 6c/X2; CONFIRMED) — Cesta: `apchat/app/chat_gui_app.cpp:228-244, 345-361, 528-613, 806, 835-881, 937, 1180-1213`. Scénář: předvyplněné `uzivatel@example.test`, všechny záložky bez účtu, protokolový žargon, psané cesty zálohy uvnitř profilu, zahozené chyby `connect`. Dopad: UX. Oprava: hinty, validace, systémové dialogy, mapování chyb. Test: prázdný výchozí e-mail.
- **M-47 · Duplicitní HW adaptéry, `device_id`, DER/Low-S, CLI a témata mezi apchat a apssh** (X1-06, X1-13; X1; CONFIRMED, podíly shody neověřeny) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/AndroidKeystoreAdapter.kt:53-72, 367-407`; `apssh/clients/android/app/src/main/java/com/autumnpartials/apssh/AndroidKeystoreDeviceKeys.kt:130-215`; `apchat/clients/apple/Sources/APCoreBridge/SecureEnclaveAdapter.swift:250-264`; `apssh/clients/apple/Sources/APSSHCoreBridge/APSSHSecureEnclaveKeys.swift:516-528`; `apchat/app/main.cpp:216-434`; `apssh/clients/cli/main.cpp:440-760`. Scénář: `device_id` implementováno 4×, Low-S 2×, `hexOf` 5×; kopie se už rozešly (M-01). Dopad: riziko nesouladu fail-closed politiky. Oprava: sdílené moduly. Test: společné vektory.
- **M-48 · Legacy chat v1 se linkuje do desktopového `apchat`** (X1-07; X1; CONFIRMED) — Cesta: `apchat/CMakeLists.txt:209-221, 304-306, 335`; `apchat/app/main.cpp:33-34, 552-558`. Scénář: CLI používá v1 úložiště a parser, GUI v2; obě hlásí aplikaci `chat`. Dopad: druhý méně auditovaný parser v produkci. Oprava: přepsat CLI na v2 nebo v1 za `APCHAT_BUILD_LEGACY_V1=OFF`. Test: `apchat` nelinkuje `apchat_core`.
- **M-49 · `apchat_v2_dispatch_intent` má asi 940 řádků; kontrakt akcí přes literály** (X1-08; X1; CONFIRMED) — Cesta: `apchat/src/v2/apchat_c_v2.cpp:1425-2365`. Scénář: neshoda akcí se projeví až za běhu (viz C-03). Dopad: nepřímý. Oprava: tabulka handlerů, generované konstanty. Test: kontraktový grep test.
- **M-50 · Android: chat i TOTP enkláva v jednom Gradle modulu** (X1-14; X1; CONFIRMED, aktuální porušení nenalezeno) — Cesta: `apchat/clients/android/settings.gradle.kts:17-18`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpEnclaveService.kt:168`. Scénář: překladač nezabrání volání JNI enklávy z hlavního procesu. Dopad: vynutitelnost izolace. Oprava: moduly `:totp-enclave`, `:totp-contract`. Test: ArchUnit.
- **M-51 · Přílohy nemají UI na žádné platformě** (X2-09; X2; CONFIRMED) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:405-414`; `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:598-636, 1091-1093`; `apchat/app/chat_gui_app.cpp:110-125`. Scénář: `blobImportFd`/`importBlob` bez volajícího; Apple `acceptBigTransfer` vrací nil. Dopad: chybějící funkce. Oprava: pickery, průběh. Test: JPEG s GPS dorazí bez EXIF.
- **M-52 · Připomínky zvoní jen při otevřené aplikaci; `AlarmQueue` duplikuje jádro** (X2-13, X1-15; X1/X2; CONFIRMED) — Cesta: `apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:1789-1795`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/APChatApp.kt:90-96`; `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/APChatCorePort.kt:112-187, 1794-1803`; `apchat/app/chat_gui_app.cpp:443-453`. Scénář: Apple `tickReminders` bez volajícího; jádro samo netiká. Dopad: funkční. Oprava: systémové alarmy, tick v jádře, odstranit `AlarmQueue`. Test: naplánovaný alarm existuje.
- **M-53 · Přístupnost téměř chybí** (X2-16; X2; CONFIRMED počty, apssh a čtečky na desktopu PLAUSIBLE) — Cesta: `apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/QrCodeComponents.kt:131`; `apchat/clients/apple/Sources/APLayouts/APChatRootView.swift:940`; `apchat/clients/apple/Sources/APDesignSystem/Components.swift:835`. Scénář: Android 1 `contentDescription`, Apple 136× pevná velikost písma, desktop bez UIA/NSAccessibility. Dopad: UX. Oprava: semantics, Dynamic Type. Test: `performAccessibilityAudit()`.

### 2.4 Low

- **L-01 · Odebrání kontaktu neukončí otevřené relace** (D1-07; D1; CONFIRMED, latentní do C-01) — `deps/ithaca-lib/src/ap/device/device.cpp:451-456, 935-940`; `apchat/src/v2/service.cpp:2927-2931`. Scénář: po `removeContact` se jen vymění vektor `ContactPeers`; už otevřená Session s kontaktem běží dál. Dopad: izolace účtů. Oprava: rozdíl registru → zavřít relace. Test: po `setContactPeers({})` vrací `receive` closed.
- **L-02 · `DatagramCipher` začíná `send_seq` od 0 s deterministickými klíči** (D1-08; D1; CONFIRMED, latentní) — `deps/ithaca-lib/src/ap/transport/noise_datagram_link.cpp:239-263, 367-388`. Scénář: opětovné vytvoření linky pro týž hovor (rebind Wi-Fi/LTE) posílá znovu seq 1, 2… pod stejným klíčem. Dopad: opakování nonce po rebindu; blokující před zapojením hovorů. Oprava: epocha linky v HKDF. Test: dvě instance nedají shodný první datagram.
- **L-03 · Jméno aplikace v ithaca-lib jako znakové pole** (D1-10; D1; CONFIRMED) — `deps/ithaca-lib/src/ap/transport/udp_link.cpp:75`. Scénář: HMAC štítek je pole znaků `a,p,s,s,h,u,d,p`; `check_app_names.py` hledá jen řetězce a hlásí PASS. Dopad: žádný bezpečnostní; `test_ap_no_app_names` to nezachytí. Oprava: neutrální štítek s verzí. Test: rozšířit `check_app_names.py`.
- **L-04 · Vendorovaný KCP upraven, VERSIONS.md uvádí neplatné hashe** (D1-11; D1; CONFIRMED) — `deps/ithaca-lib/3rd-party/VERSIONS.md:4, 21`; `deps/ithaca-lib/3rd-party/kcp/ikcp.c:794, 840`. Scénář: commit `39b1ee2` přidal tři záplaty do `ikcp.c`, dokument tvrdí, že se soubory neupravují. Dopad: auditovatelnost. Oprava: zapsat záplaty a hashe. Test: CI kontrola SHA-256.
- **L-05 · UDP robustnost: `ikcp_create` bez kontroly NULL, zahozený `ikcp_input`, prázdný datagram, chyba soketu shodí linku** (D1-12, D1-13; D1; CONFIRMED) — `deps/ithaca-lib/src/ap/transport/udp_link.cpp:46-52, 161-163, 269`; `deps/ithaca-lib/src/net/punch.cpp:158-161, 280`. Scénář: OOM → dereference NULL v konstruktoru; záplava prázdných datagramů brzdí výběr platných; ICMP chyba na Windows zavře linku. Dopad: dostupnost přímé cesty. Oprava: kontroly, čítače, `SIO_UDP_NETRESET`. Test: 1000 prázdných datagramů + 1 platný.
- **L-06 · Globální zámek PSA a import klíče na každý paket** (D1-14; D1; CONFIRMED v kódu, dopad neměřen) — `deps/ithaca-lib/src/crypto/psa_support.cpp:19-30`; `deps/ithaca-lib/src/crypto/aead.cpp:45-48, 72-75`. Scénář: velký přenos blobu zdržuje šifrování ostatních relací na jednom procesovém mutexu. Dopad: výkon. Oprava: držet importovaný klíč. Test: benchmark.
- **L-07 · Adaptér HW klíčů: `destroy` na cizím vlákně, shodné klíče se neodmítají** (D1-15; D1; PLAUSIBLE) — `deps/ithaca-lib/src/ap/c_api/ap_c.cpp:251-285`; `deps/ithaca-lib/include/ithaca/ap/ap_c.h:117`. Scénář: hostitel uvolní `user_data` po `ap_device_free`, `destroy` přijde později z vlákna spojení. Dopad: robustnost hranice C ABI. Oprava: dokumentovat/počkat, odmítnout shodu. Test: `destroy` právě jednou.
- **L-08 · Odvolání zařízení na relayi: revoke závislé na pořadí, živé datové nohy běží dál** (D2-03, D2-09; D2; CONFIRMED) — `relay/ap_relay/hello.py:123-129`; `relay/ap_relay/device_add.py:172-186`; `relay/ap_relay/connect.py:41-58`; `relay/ap_relay/broadcast.py:34-39`; `relay/ap_relay/leg.py:199-202`. Scénář: `RedisError` mezi zápisem seznamu vN+1 a `broadcast.revoke` nechá staré zařízení připojené; spárovaná noha běží v `_pipe` dál. Dopad: prodloužené okno po revoke. Oprava: revoke hned po zápisu, kontrola volajícího v `open_session`, mapa noh. Test: `RedisError` při `delete_push_tokens`.
- **L-09 · Pojistky izolace helperu slabší, než tvrdí** (GATE-12, D2-05; 2/G4; CONFIRMED pro Containerfile) — `apchat/CMakeLists.txt:224-233`; `apchat/clients/android/app/src/main/cpp/CMakeLists.txt:57-70`; `build-apchat.sh:51`; `relay/deploy/Containerfile.ap-relay:160-171`. Scénář: `nm -D` po `strip` statické symboly nevidí; hlášky tištěné bezpodmínečně; jen přímé `LINK_LIBRARIES` u knihoven. Dopad: riziko tiché regrese; aktuální binárky čisté. Oprava: kontrola před strip, tranzitivní sběr. Test: negativní build.
- **L-10 · Provenience buildu: špinavý strom jako HEAD, zastaralý výchozí `APPS_COMMIT`** (D2-08, G9-05; 2/G9; CONFIRMED mechanismus, fakta o stavu stromu v nálezu zastaralá) — `relay/deploy/container-build-ap-relay.sh:30-62`; `build-relay.sh:159-166`; `relay/deploy/Containerfile.ap-relay:30`; `relay-deploy.html:361, 810`. Scénář: build ze stromu s necommitnutými změnami označí manifest a stránku commitem HEAD. Dopad: dohledatelnost. Oprava: odmítnout špinavý strom v prod, odstranit výchozí ARG. Test: build bez `--build-arg` selže.
- **L-11 · Reprodukovatelnost obrazu částečná; SGID adresář `/var/mail`** (D2-10, G9-03; 2/G9; CONFIRMED) — `relay/deploy/Containerfile.ap-relay:32-38, 213`; `relay/ap_relay/downloads.py:440-441`. Scénář: dva buildy téhož commitu dají jiný SHA-256 (`time.time()`); `chmod -s` se aplikuje jen na soubory. Dopad: brána „0 SUID/SGID“ doslovným příkazem neprojde (1 adresář, 0 souborů). Oprava: `SOURCE_DATE_EPOCH`, chmod i na adresáře + ověření. Test: `test -z "$(find / -xdev -perm /6000)"`.
- **L-12 · Relay: logika skupin rozdělená, zploštěné stavy, bez catch-all; `layers.json` jedna vrstva** (D2-11, X1-16; 2/X1; CONFIRMED) — `relay/ap_relay/control.py:148-180, 339-342`; `relay/layers.json:1-5`; `relay/ap_relay/store.py` (1151 ř.). Scénář: handler vyhodí jinou výjimku než `RedisError` a spojení skončí bez `bye`; `group_member_limit` se vrátí jako `invalid`. Dopad: žádný. Oprava: viz sekce 6. Test: handler s `ValueError` vrátí `unavailable`.
- **L-13 · Build kontejneru není bez varování (74 varování kompilátoru)** (G9-04; G9; UNVERIFIED) — `apchat/src/v2/vfs_aead.cpp:465`; `deps/ithaca-lib/include/ithaca/ap/connection/link_events.h:20, 25, 31`; `deps/ithaca-lib/src/gui/imgui_ui_more.cpp:505`. Scénář: GCC 14 -O3 hlásí 45× `-Wmaybe-uninitialized`, 21× `-Wstringop-overread`, 5× `-Wfree-nonheap-object`, 2× `-Wformat-truncation`, 1× `-Wclass-memaccess`. Dopad: neprokázán; `memset` nad `AeadFile` doporučen k ručnímu posouzení. Oprava: projít, `-Werror`. Test: grep logu.
- **L-14 · Mapa kódu relay je zastaralá a build ji nekontroluje** (G2-01; G2; UNVERIFIED) — `relay/docs/code-map/`; `tools/build/common.sh:177-195`. Scénář: `codemap.py --check --root relay` končí exit 1; `run_codemap_lint` `--check` nespouští. Dopad: žádný. Oprava: přegenerovat, `--check`. Test: build selže při zastaralé mapě.
- **L-15 · Hygiena: e-maily na reálné doméně `firma.cz`, neverzovaný `grafika-mockup-html/`** (G8-04, G8-05, X1-18; G8/X1; CONFIRMED pro X1-18) — `relay/tests/conftest.py:43`; `docs/architektura.html:543, 718`; `grafika-mockup-html/feedback_server.py:36, 38-45`; `grafika-mockup-html/variant-1/apssh.html:448`. Scénář: 56 výskytů; mockupy s hostname `gw-eu-01.<reálná .cz doména>`; server servíruje kořen repa včetně `.git` na loopbacku s CORS `null`. Dopad: žádný. Oprava: `example.*`, `.gitignore` nebo přesun. Test: grep.
- **L-16 · `group_roster.1`: aplikace do paměti před autorizací a zápisem** (D3-08; D3; CONFIRMED, latentní) — `apchat/src/v2/service.cpp:3063-3092`. Scénář: odebraný člen M přepošle roster v2 jako první; paměť je na v2, DB zůstane na v1. Dopad: odebraný člen si po restartu oběti udrží přístup. Oprava: autorizace před `applyRoster`, transakčně. Test: po restartu zpráva M s `roster_ver=1` odmítnuta.
- **L-17 · Úložný DoS mimo kvóty (`peer_have`, historie rosterů)** (D3-09; D3; CONFIRMED, latentní) — `apchat/src/v2/service.cpp:3227-3251`; `apchat/src/v2/store.cpp:1224-1234`; `apchat/src/v2/group_roster.cpp:215-246`. Scénář: kontakt posílá Ack/Read rámce s náhodným `origin_device_id` a `stream`; každý vytvoří nový řádek. Dopad: dostupnost. Oprava: limity. Test: 10 000 Ack rámců.
- **L-18 · Windows: cesty jako ANSI vs UTF-8, závislost na UTF-8 manifestu; konzolová aplikace** (D3-13, D6c-21; 3/6c; PLAUSIBLE, pro dodávané exe z velké části vyvráceno manifestem) — `apchat/src/v2/service.cpp:1071, 1076`; `apchat/src/v2/store.cpp:567, 2798, 2836`; `apchat/src/totp/totp.cpp:313`; `deps/ithaca-lib/cmake/IthacaLib.cmake:110-137`. Scénář: reálné pro DLL načtenou hostitelem bez manifestu (`python.exe`): keyport se přečte jako NotFound a přepíše. Dopad: riziko bricku trezoru. Oprava: `u8path()` všude, nepřepisovat keyport. Test: Windows bez manifestu.
- **L-19 · `is_invisible` fail-open při chybě načtení** (D3-15; D3; CONFIRMED) — `apchat/src/v2/ithaca_transport.cpp:192-194`. Scénář: `loadAppSettings` selže, `setInvisible` se nezavolá a následný `connect()` uživatele zveřejní. Dopad: únik přítomnosti. Oprava: fail-closed. Test: mock Busy.
- **L-20 · Scratchpad: vyčerpání Lamportova čítače zamkne pad** (D3-16; D3; CONFIRMED, latentní) — `apchat/src/v2/scratchpad.cpp:46-51, 333, 351, 368`. Scénář: kontakt pošle `scratchpad.1` s `counter = kMaxSeqV2`; každá další lokální úprava i smazání selže. Dopad: trvalé poškození padu. Oprava: omezit skok. Test: `counter = kMaxSeqV2`.
- **L-21 · Tajemství v paměti jako neměnné řetězce** (D3-19, D6b-19, D6c-18, D5-14; 3/5/6b/6c; CONFIRMED, vnitřní kopie ImGui PLAUSIBLE) — `apchat/src/v2/apchat_c_v2.cpp:939-949`; `apchat/clients/apple/Sources/APTotpContract/TotpEnclavePort.swift:409-414`; `apssh/clients/apple/Sources/APSSHCoreBridge/AppViewModel.swift:248-292`; `apchat/app/chat_gui_app.cpp:1099`; `apssh/src/ssh/ssh_server.cpp:143-150`; `apssh/clients/cli/main.cpp:669-680, 754-761`. Scénář: `master_key_hex` v JSON, PIN/passphrase jako String, kbdint odpověď v libssh do konce spojení, `APSSH_PROXY_PASSWORD` z prostředí. Dopad: delší expozice při dumpu paměti. Oprava: binární parametry, `SecureBytes`, `secureZero`. Test: sentinel v haldě.
- **L-22 · Duplicitní ručně psaná kryptografie bez KAT, mrtvý kód, WAL vs DELETE** (D3-20; D3; CONFIRMED) — `apchat/src/v2/migration.cpp:121-495, 1627-1769`; `apchat/src/v2/frames.cpp:930-1072`; `apchat/src/v2/store.cpp:582, 1990-2104`. Scénář: Argon2id/BLAKE2b ve dvou kopiích, KAT jen u kopie TOTP; `exportPlaintextBackup` a `MigrationPskChannel` bez produkčního volajícího. Dopad: riziko odchylky KDF. Oprava: KAT RFC 9106 i pro migrační kopii, sdílet implementaci. Test: vektor.
- **L-23 · Skartace TOTP trezoru není kryptografická** (D4-11; D4; CONFIRMED) — `apchat/src/totp/totp.cpp:1112-1132`; `apchat/app/totp_helper_app.cpp:741-744`. Scénář: `resetVault` přepíše soubor nulami a smaže `.keyport`; UI hlásí „kryptograficky skartován“. Dopad: stará kopie lámatelná offline; zavádějící text. Oprava: po C-05 smazáním HW klíče. Test: záloha před resetem nejde otevřít.
- **L-24 · NFC normalizace fráze jen podmnožina Unicode** (D4-12; D4; CONFIRMED) — `apchat/src/totp/totp_export.cpp:692-700, 782-805`; `apchat/src/totp/utf8_nfc_tables.h:19-32`. Scénář: fráze s U+0622 zadaná jednou složeně a jednou rozloženě dá jiný klíč a import selže. Dopad: dostupnost zálohy. Oprava: odmítat nepokryté znaky nebo úplné tabulky. Test: U+0622.
- **L-25 · Částečný import zůstává v RAM, duplicity, C ABI bez zámku** (D4-15; D4; CONFIRMED) — `apchat/src/totp/totp_export.cpp:1231-1259`; `apchat/src/totp/totp_c.cpp:276, 308, 474-490`. Scénář: `mergeTotpEntries` selže uprostřed na limitu 1024 a přidané položky zůstanou v RAM; dvojí sken téhož URI vytvoří dvě položky. Dopad: konzistence trezoru. Oprava: transakční import, mutex. Test: TSan.
- **L-26 · `PamVerifier`/`verifier_windows` program apssh nepoužívá; cesta přes C API prozradí správnost hesla** (D5-03, D5-15; D5; CONFIRMED) — `apssh/clients/cli/main.cpp:1322-1335, 1349, 1450`; `apssh/src/ssh/ssh_server.cpp:171-181`; `apssh/src/osauth/verifier_pam.cpp:61-62, 85-86`. Scénář: CLI i GUI vždy předají `AccessPassword`; přes C API banner `password_expired` potvrdí uhodnuté heslo účtu OS. Dopad: mrtvá větev, zavádějící texty. Oprava: jeden model, jednotné `bad_password`. Test: banner se neliší.
- **L-27 · apssh GUI: QR `apssh://` nikdo nečte** (D5-08; D5; CONFIRMED) — `apssh/clients/gui/controller.cpp:472-487`; `apssh/clients/gui/gui_app.cpp:586-597`. Scénář: uživatel naskenuje QR telefonem a nic se nestane; schéma `apssh://` žádný klient neregistruje ani neparsuje. Dopad: dead stub. Oprava: napojit nebo odstranit. Test: kontraktní test.
- **L-28 · Žádná lokalizace GUI; `--lang` bez účinku** (D5-10, X2-15; 5/X2; CONFIRMED) — `apssh/clients/gui/gui_app.cpp:1136-1138`; `apchat/app/chat_gui_app.cpp:190-191`; `apchat/clients/android/app/src/main/AndroidManifest.xml:15`. Scénář: uživatel s `--lang en` dostane celé okno česky; Android nemá `strings.xml`, Apple `.lproj`. Dopad: UX. Oprava: i18n vrstvy. Test: `--lang en`.
- **L-29 · Chybí CMake pojistka proti TEST_HOOKS v Release; testovací švy v binárce** (D5-11; D5; CONFIRMED) — `apssh/CMakeLists.txt:28`; `apssh/clients/gui/controller.cpp:951-961`; `apssh/src/c_api/apssh_c_access.cpp:115-136`. Scénář: ruční `cmake -DCMAKE_BUILD_TYPE=Release -DAPSSH_ENABLE_TEST_HOOKS=ON` projde bez chyby. Dopad: drží jen konvence skriptu. Oprava: `FATAL_ERROR`. Test: Release + hooks selže.
- **L-30 · Omezení pokusů apssh: globální strop spojení, minimum hesla 6, bez eskalace** (D5-12; D5; CONFIRMED) — `apssh/src/access/remote_access.cpp:160`; `apssh/src/ssh/access_control.cpp:53-64`. Scénář: jedno zařízení účtu otevře 16 nepřihlášených relací po 120 s a zablokuje službu ostatním. Dopad: DoS od vlastního zařízení, slabé heslo. Oprava: limit na DeviceId, eskalace. Test: 3. nepřihlášené spojení dostane Busy.
- **L-31 · Windows: potomci dědí všechny handly včetně socketů** (D5-13, D6c-11; 5/6c; D6c CONFIRMED v kódu, dědění na Windows PLAUSIBLE) — `deps/ithaca-lib/src/process/process_win.cpp:199-209`; `deps/ithaca-lib/src/net/socket.cpp:222, 277, 544`. Scénář: PowerShell spuštěný vzdáleným `exec` nebo TOTP helper zdědí TLS soket k relayi. Dopad: narušuje deklarovanou síťovou izolaci helperu. Oprava: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `WSA_FLAG_NO_HANDLE_INHERIT`. Test: výpis handlů potomka.
- **L-32 · apssh: realm lze přepsat, `serve()` nekontroluje `peerAccountFp`** (D5-16; D5; CONFIRMED) — `apssh/include/ithaca/apssh/access/remote_access.h:51`; `apssh/src/access/remote_access.cpp:313-347`. Scénář: `apssh --realm apchat` zaregistruje zařízení do realmu s kontakty. Dopad: oslabené oddělení realmu. Oprava: fixovat realm, odmítat relace s `peer_account_fp`. Test: `--realm apchat` selže.
- **L-33 · `apssh listen` obsahuje echo službu „apsshtest“ bez limitu vláken** (D5-17; D5; CONFIRMED) — `apssh/clients/cli/main.cpp:141, 1286-1307, 1404-1409`. Scénář: každá relace jiné aplikace než route/punch/apssh se přijme a spustí nové vlákno bez sklízení. Dopad: DoS, testovací nástroj v produkci. Oprava: pod TEST_HOOKS. Test: relace „foo“ odmítnuta.
- **L-34 · JNI: uživatelské řetězce přes Modified UTF-8** (D6a-16; 6a; CONFIRMED) — `apchat/clients/android/app/src/main/cpp/apchat_jni.cpp:214`; `apchat/clients/android/app/src/main/cpp/apchat_totp_jni.cpp:199`; `apssh/clients/android/app/src/main/cpp/apssh_jni.cpp:245`. Scénář: název zařízení s emoji mimo BMP dorazí do jádra jako CESU-8. Dopad: neplatné UTF-8 pro emoji. Oprava: `ByteArray`. Test: rename „Pixel 📱“.
- **L-35 · macOS SwiftUI klient není plnohodnotný** (D6b-13; 6b; CONFIRMED) — `apchat/clients/apple/Sources/APChatApp/APChatApp.swift:50-101`; `apchat/clients/apple/Sources/APLayouts/QRCodeSupport.swift:211-241`. Scénář: bez skeneru, menu, Settings scény, reakce na zámek obrazovky. Dopad: odemčený trezor až 90 s po zámku. Oprava: `NSWorkspace` observery, `.commands`. Test: `screensDidSleepNotification` zamkne.
- **L-36 · Apple: necitlivá kopie do schránky, nepravdivé diagnostické texty** (D6b-20; 6b; CONFIRMED) — `apchat/clients/apple/Sources/APLayouts/ContactsView.swift:665-672`; `apchat/clients/apple/Sources/APLayouts/APChatRootView.swift:837-839`. Scénář: safety code jde přes `UIPasteboard.general` do Universal Clipboard; panel uvádí „TotpXPC“ jako fakt. Dopad: zanedbatelný. Oprava: jedna utilita, texty ze stavu. Test: snapshot.
- **L-37 · Aplikační kód apssh ve jmenném prostoru `ithaca::`** (X1-17; X1; CONFIRMED) — `apssh/include/ithaca/apssh/ssh/byte_stream.h:21`; `apssh/CMakeLists.txt:94-96`. Scénář: hlavičky pod `apssh/include/ithaca/`, jmenné prostory `ithaca::apssh::*`, cíle `ithaca_osauth`. Dopad: žádný. Oprava: `apssh::`. Test: lint.
- **L-38 · Helper `--ipc-stdio` je mrtvý režim; řádek se čte bez limitu** (GATE-10, D4-13, D6c-19; 4/6c/G4; CONFIRMED) — `apchat/app/totp_helper_app.cpp:123-125, 201-288`; `apchat/app/chat_gui_app.cpp:341-342`. Scénář: trezor nelze v IPC odemknout, `verify_code` vždy `vault_locked`; desktop kód se opisuje ručně. Dopad: žádný přímý. Oprava: odstranit nebo dokončit s rate limitem. Test: 10 MiB řádek vrátí `invalid_request`.

### 2.5 Informational

- **I-01 · Protokol a dokumentace popisují neexistující architekturu** (D1-17, D4-16, D5-22, D6c-22, X1-19, X2-21; UNVERIFIED jako nálezy, fakta ověřena bránou G7) — `FINAL_PRODUCTION_REVISION_PROTOCOL.md:36, 40-41, 79-80, 94-98, 118, 133, 135`; `docs/gui/apssh-gui.html:148-170`. `secondary_service_key_pin` = `RelayEndpoint::service_key`, `MAX_BOX_BYTES` = `kInviteBoxMaxBytes`; web UI `on_first_visit` neexistuje; WinUI/AppContainer/Named Pipe/TPM odstraněny; `Containerfile.ap-relay` je v `relay/deploy/`; protokol uvádí WAL, kód `journal_mode=DELETE`; GUI test linkuje chat i TOTP do jedné binárky. Oprava: přepsat D6 Windows, D8 a G7 na cíle nezávislé na technologii, doplnit macOS/Linux desktop.
- **I-02 · Stav bran a repa: přeskočené testy, HEAD se posunul, E2E testy apssh se v Release neregistrují** (GATE-13, G2-02, D5-21; UNVERIFIED) — `deps/ithaca-lib/cmake/ThirdParty.cmake:48`; `apchat/CMakeLists.txt:305-307`; `apssh/CMakeLists.txt:293-302`. Oprava: zmrazit strom, `Skipped` = nesplnění, smoke testy pro Release.
- **I-03 · Git metadata a drobnosti** (G8-06, G8-07; UNVERIFIED) — jediná autorská identita s osobní adresou na freemailu (224 záznamů); IP adresy a popisky v odstraněném preview kódu (commity `3b769f7`, `b8ea795`); `tools/nat/stun_probe.py:5` a `tools/nat/lifetime_probe.py:18` kontaktují veřejné STUN servery.
- **I-04 · `p256Verify` přijímá High-S** (D1-16; UNVERIFIED) — `deps/ithaca-lib/src/crypto/p256.cpp:169-191, 211-227`. Dopad nenalezen. Oprava: `p256VerifyStrict`.
- **I-05 · Drobnosti jádra apchat** (D3-17 CONFIRMED; D3-22, D3-23 UNVERIFIED) — `sent_at_ms` protistrany řídí řazení (`apchat/src/v2/store.cpp:1099-1108`); `SQLITE_OMIT_LOAD_EXTENSION` jen pro neexistující amalgamaci, desktop linkuje systémovou SQLite (`apchat/CMakeLists.txt:60-83`); zahození události bez signálu a `PresenceChangedEvent` bez identity (`apchat/src/v2/service.cpp:700-714`).

---

## 3. Matice odolnosti externích knihoven (Doména 8)

Stav řádku je nejhorší stav napříč doménami.

| # | Knihovna / vrstva | Stav | Důkazy |
|---|---|---|---|
| 1 | **Mbed TLS / PSA Crypto** | PARTIAL | Splněno: selhání `psa_crypto_init` vrací chybu (`deps/ithaca-lib/src/crypto/psa_support.cpp:29-43`); selhání RNG nuluje výstup (`deps/ithaca-lib/src/crypto/random.cpp:15-19`); all-zero/low-order X25519 odmítnuty (`deps/ithaca-lib/src/crypto/x25519.cpp:87-92`); krátký vstup AEAD odmítnut, výstup po chybě mazán (`deps/ithaca-lib/src/crypto/aead.cpp:65-87`); PBKDF2 v TOTP s kontrolou návratových kódů (`apchat/src/totp/totp.cpp:368-431`). Výhrady: dešifrovaný text kopírován do `std::vector` bez nulování (`deps/ithaca-lib/src/ap/secure/noise.cpp:98-99`); globální zámek (L-06); High-S (I-04); v apssh Release bez stack protectoru a tři kopie v procesu (M-21). Nečteno: `tls_client.cpp`, `hash.cpp`. |
| 2 | **SQLite3 (`AeadVfs`)** | PARTIAL | Splněno: `xDlOpen=nullptr` (`apchat/src/v2/vfs_aead.cpp:580`), `ENABLE_LOAD_EXTENSION=0` + DEFENSIVE (`apchat/src/v2/store.cpp:92-99`), mmap vypnut, journal a temp šifrovány, `SQLITE_FULL/CORRUPT/BUSY` mapovány bez detailů (`apchat/src/v2/store.cpp:57-86`), zavření DB na pozadí (`apchat/src/v2/service.cpp:1345-1354`). Nesplněno: `SQLITE_OMIT_LOAD_EXTENSION` jen pro neexistující amalgamaci, desktop linkuje `/usr/lib/libsqlite3.dylib` (I-05); neúplný koncový blok → trvalý CORRUPT (M-07); AAD neváže verzi stránky (rollback stránky lokálním útočníkem); WAL se nepoužívá; Apple bez `beginBackgroundTask` (H-06). Empirický test nulového plaintextu a `0xdead10cc` nespuštěn. |
| 3 | **`nlohmann/json`** | PARTIAL | Splněno: parse bez výjimek ve všech vrstvách (`deps/ithaca-lib/src/ap/connection/compat.cpp:84`; `apchat/src/v2/apchat_c_v2.cpp:457-471`; `apchat/src/totp/totp_c.cpp:159-177`; `apssh/src/ssh/access_control.cpp:224-268`), limity 64 KiB / 256 KiB / 4096 B, předkontrola hloubky ≤ 32 v apchat C ABI, `error_handler_t::replace`, `guardedCall` na vstupních bodech. Výhrady: výjimky na Core Worker vlákně `guardedCall` nezachytí (M-06); test s hluboce zanořeným JSON ani fuzzing nespuštěn; hloubka v apssh a ithaca-lib netestována. |
| 4 | **KCP** | PARTIAL | Splněno: vstup až po HMAC a anti-replay (`deps/ithaca-lib/src/ap/transport/udp_link.cpp:255-269`), poškozené hlavičky odmítnuty (`deps/ithaca-lib/3rd-party/kcp/ikcp.c:773-795`), nulové okno detekováno (`deps/ithaca-lib/src/ap/transport/udp_link.cpp:129-146`), fronty omezeny `rcv_wnd` 1024 a zpětným tlakem. Výhrady: L-05 (NULL, návratový kód), L-04 (nezdokumentované záplaty), L-03. |
| 5 | **`libssh` (apssh)** | PARTIAL | SFTP/SCP/pcap vypnuto: PASS (`apssh/cmake/Libssh.cmake:22-33`; `nm -gU libssh.dylib` bez `sftp_*`/`ssh_scp_*`/`ssh_pcap_*`). Silné algoritmy: PASS (`apssh/src/ssh/bridge.h:43-45`; vyjednaný algoritmus za běhu nezachycen). Návratové hodnoty: PASS (`apssh/src/ssh/ssh_server.cpp:505-549`). Čištění tajemství: PARTIAL, kbdint odpověď žije v haldě do konce spojení (L-21). |
| 6 | **Android KeyStore / Biometric / Binder / ART** | PARTIAL | KeyStore PARTIAL: `StrongBoxUnavailableException` → TEE s fail-closed `securityLevel` (`apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/AndroidKeystoreAdapter.kt:312-363`), jiné výjimky bez fallbacku a tichá regenerace (M-29), KEK trezoru bez autentizace (C-05), neatomický wrap (M-28). Biometric PASS: `KeyPermanentlyInvalidatedException`, `AEADBadTagException`, `UserNotAuthenticatedException` ošetřeny (`apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/BiometricTotpUnlocker.kt:253-304`). Binder PARTIAL: `callingUid`, `DeadObjectException` zachycen (`apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/bridge/TotpEnclavePort.kt:250-277`), bez rebindu a rate limitu (M-12), sdílené UID. ART/JNI PARTIAL: staticky v pořádku, Modified UTF-8 (L-34). CheckJNI a zařízení netestováno (chybí build). |
| 7 | **Apple Security / Keychain / LAContext / ARC** | PARTIAL (SwiftUI klient) · FAIL (macOS C++ desktop) | SwiftUI PASS části: chyby `SecItemCopyMatching` ≠ NotFound = fail-closed (`apchat/clients/apple/Sources/APCoreBridge/SecureEnclaveAdapter.swift:205-209`), `CFError` konzumován (tamtéž `:304-311, 394-398`), `Unmanaged` lifecycle korektní (`apchat/clients/apple/Sources/APCoreBridge/LiveAPChatCoreAdapter.swift:396-451`), `scenePhase` zamyká (`apchat/clients/apple/Sources/APChatApp/APChatApp.swift:81-96`). FAIL části: M-14, M-36, H-20, M-34, C-06, L-35. macOS ithaca::gui: žádné `SecItem*`/`SecKey*`/`LAContext` (C-07). Chování v podepsané aplikaci neověřitelné (H-17). |
| 8 | **Windows NCrypt / NamedPipe / WinRT** | FAIL | Vrstva byla commitem `b8ea795` odstraněna bez náhrady; cíle řádku zůstávají nesplněné. NCrypt/TPM: žádné volání, klíče softwarové (C-07); scénář „přechodná chyba TPM vs `NTE_BAD_KEYSET`“ nelze testovat. Named Pipe: neexistuje; jediné IPC je mrtvý stdio režim s limitem kontrolovaným až po neomezeném `getline` (L-38). HANDLE vs fd: PARTIAL, jádro cesty odděluje a validuje (`apchat/src/v2/service.cpp:1531-1577`), GUI import nevolá, na Windows nespuštěno. WinRT/DispatcherQueue: N/A (SDL3 smyčka; blokující KDF viz M-37). |
| 9 | **Kamera / QR** | FAIL | Android (CameraX 1.4.1, ZXing 3.5.3) PASS: jen QR_CODE, výjimky zachyceny, `imageProxy.close()` ve finally, `unbindAll`, ruční fallback (`apchat/clients/android/app/src/main/java/com/autumnpartials/apchat/ui/QrCodeComponents.kt:236-361`). Apple PARTIAL: fallback při odepření, `stopRunning` ve `viewWillDisappear`, ale jednorázový skener (M-33), celé URL do jádra (H-12), selhání konfigurace bez fallbacku. Desktop FAIL: `SDL_CAMERA OFF`, žádný dekodér. Formáty QR mezi platformami nekompatibilní (H-12); tok za skenem pracuje s falešným kódem (C-03). Obří payload odmítá jádro (`apchat/src/v2/invite.cpp:158-176`, limity `MultiQrAssembler`). |

**Dodatek mimo tabulku protokolu:** Redis PARTIAL (`relay/ap_relay/control.py:341-342`; L-08, L-12) · vlastní Argon2id + BLAKE2b PASS pro kopii TOTP (vektor RFC 9106 §5.3), migrační kopie bez KAT (L-22) · vlastní SHA-1/HMAC-SHA1 PASS (vektory RFC 6238 jednotlivě nekontrolovány) · vlastní Unicode NFC PARTIAL (L-24) · ithaca::gui / SDL3 / ImGui / ithaca::process FAIL (H-11, M-15, M-42, M-43, M-44) · `ithaca::io private_file` PASS (Windows větev čtena částečně, nespuštěna).

---

## 4. Výsledky ověřovacích bran G1–G9

| Brána | Stav | Výsledek |
|---|---|---|
| **G1** ithaca-lib testy | **PARTIAL** | Rev `39b1ee2`, Release, 187 registrovaných. Sériový běh: 184 PASS, 0 FAIL, 3 SKIPPED (`test_artifact_python`, `test_artifact_cross_python_writer`, `test_artifact_cross_cpp_writer`: chybí `.venv`), rc=0, 60,8 s. `test_ap_no_app_names` PASS. Nedeterminismus: `-j6` = 183 PASS / 1 FAIL (`test_ap_transport_link_runner`); 6× `test_ap_*` s `-j8`: 2× čisté, 3× FAIL `test_ap_python`, 1× FAIL `test_ap_transport_udp_link`; `test_ap_python` samostatně 7/8. Stroj sdílen (load asi 33). Požadavek 100 % nesplněn: 3 testy se nevykonaly, sada není deterministická. |
| **G2** relay testy & lint | **PASS** | pytest: 146 passed za 51,84 s (0 failed/skipped), Python 3.15.3, proti `deps/ithaca-lib/build/ap/libap.dylib`. `codemap.py --lint --root relay`: 0 chyb, 0 varování (i s `--layers`). Mimo bránu: `--check` končí exit 1 (L-14). Poznámky: Doména 2 nezávisle hlásí 147 passed v jiném prostředí (rozdíl nevysvětlen); testováno na Pythonu 3.15, obraz používá 3.12 se zamčeným `requirements.lock`. |
| **G3** apchat & apssh C++ testy | **PASS** | `build-apchat` Release: 24/24 PASS (44,7 s). `build-apssh` Release, `APSSH_ENABLE_TEST_HOOKS=OFF`: 11/11 PASS (6,3 s). Čerstvý build (582 + 617 kroků): 0 varování kompilátoru u vlastních cílů (`-Wall -Wextra`; third-party s `-w`); 3× `ld: warning: ignoring duplicate libraries` u apchat. Výhrady: s `-j4` nestabilní `test_apchat_python` (M-17); E2E Python testy apssh se v Release neregistrují (I-02). |
| **G4** Binární izolace TOTP | **PASS (jen macOS arm64)** | `libapchat_totp.dylib` (sha256 `4c62a6ed…ebc41d`, dist = build): `otool -L` jen Security, CoreFoundation, libc++, libSystem; 116 importů, 0× `sqlite3_`/`apchat_v2_`/`ithaca::ap`/`ithaca::net`/socket/DNS. `libapchat_totp.a`: jen `totp.cpp.o`, `totp_export.cpp.o`. `apchat-totp-helper` (`b9fdcbb0…f2f22b`): jen systémové frameworky, 794 importů, 0 socketových/DNS, link line bez `ithaca_net`/`ap_*`/sqlite; importuje `_fork`, `_execvp`, `_posix_spawnp`, `_dlopen`, NSURL. NOT_RUN: `readelf -d` na Android `.so` (žádné NDK ani APK), Windows `dumpbin`. Binárky adhoc podepsané, nestripované, `minos 26.0`. Pozor: linková izolace není procesová izolace (C-05, C-06, C-08). |
| **G5** Android build & podpis | **NOT_RUN** | Chybí Android SDK/NDK, Gradle i wrapper; v repu ani `dist/` není žádné `.apk`/`.aab`. Staticky: 39 `@Test` v 8 souborech; release bez `AP_KEYSTORE_*` vznikne nepodepsaný; v2+v3 podpis, `arm64-v8a`, minSdk 31, targetSdk 35; žádný skript nevolá `assembleRelease` (H-08). |
| **G6** Apple testy | **PARTIAL** | Host jen CommandLineTools, Swift 6.3.2. Oba balíčky se přeložily (48 a 37 kroků, rc=0), ale **vykonáno 0 testů** z deklarovaných 30 (apchat) + 12 (apssh) `@Test`. Linker: „building for macOS-14.0, but linking with dylib … built for newer version 26.0“. Brána projde naprázdno (M-16). |
| **G7** Windows validace | **NOT_RUN** | `apchat/clients/windows` a `apssh/clients/windows` neexistují; brána je ve znění protokolu bezpředmětná. Na hostu není pwsh, MSVC, clang-cl, mingw, wine ani dotnet. Staticky: Windows větve existují (DACL v `deps/ithaca-lib/src/io/private_file.cpp`, `CreateProcessW`, `WDA_EXCLUDEFROMCAPTURE`). Chybí izolace helperu, DPAPI/TPM, Authenticode, symbolová kontrola, Windows CI (C-08, M-18). |
| **G8** Hygiena repozitářů | **FAIL** | 574 souborů, 215 commitů (20,8 MB patch). Nálezy: reálné hostnamy v historii, 13 commitů (H-09); odkazy na aplikační repo v README balíku a HTML (M-19); `firma.cz` 56× a mockupy (L-15). Čisté: aktuální strom bez reálných hostnamů v URL, 0 privátních klíčů (7 shod jsou konstanty hlaviček libssh), 0 tokenových vzorů ve stromu i historii, žádný `.pem/.key/.jks/.p12/.env`; živé stránky GW odkazují jen na `ithaca-lib`. Soubory `.env` ani `~/.ssh` nebyly čteny. |
| **G9** Kontejner ap-relay | **PARTIAL** | Build přesně podle Containerfile neprošel z důvodu prostředí (amd64-only digest na arm64 hostu, 2× OOM `cc1plus` ve 2 GiB). Náhradní build s arm64 digestem téhož tagu: exit 0 za asi 8 min, **není ověřením produkčního x86_64 obrazu**. Není clean: 84 řádků `warning:` (10 apt, 74 kompilátor; L-13). Obraz: user `ap`, 220 MB. `/healthz` 200; bez proxy hlavičky 403; `/` 200 (78126 B), `/apchat` 200 (71199 B), `/apssh` 200 (70792 B); CSP `default-src 'none'`. **`/download/apchat-android.apk` 404, `/download/apssh-android.apk` 404.** Linux tar.gz 200, 14324831 B, SHA-256 `d890411b…17323fd3` shodné s manifestem i stránkou. Traversal 404. SUID/SGID: 0 souborů, 1 adresář `/var/mail` (L-11). |

---

## 5. Analýza Blast Radiusu & Incident Response Runbook

### 5.1 Tabulka Blast Radiusu (skutečný stav kódu)

| Scénář | Android | iOS / macOS SwiftUI | Desktop ithaca::gui (Windows/macOS/Linux) |
|---|---|---|---|
| **(a) Kompromitace ap-relay (Redis, TLS, DNS)** | **Nedotčeno:** lokální DB, HW klíče P-256, TOTP trezor (enkláva nemá síť). APChat s relayem vůbec nekomunikuje (C-02). APSSH pin vynucuje. **Zasaženo/oslabeno:** párování kontaktu nic neověřuje (C-03); MITM banner nespolehlivý (H-16). | **Nedotčeno:** SE klíče, master klíč, trezor; pin mismatch = nezavíratelný banner. **Oslabeno:** párování neověřuje (C-04); průvodce hlásí falešný úspěch (H-18). | **Nedotčeno:** DB, klíče, trezor (helper bez sítě). **Oslabeno:** bez pinu TOFU při prvním spojení (H-01) + testovací TLS kořen (M-01); pozvánka bez potvrzení kódu (M-41). |
| **(b) RCE v síťovém parseru / hlavním procesu** | **Nedotčeno:** soukromé P-256 klíče (lze je ale používat jako orákulum), paměť `:totp` (`PR_SET_DUMPABLE=0`), PIN v `biometric.wrap`. **Zasaženo:** master klíč DB a celý chat; soubor trezoru + KEK → seedy po offline prolomení PINu/gesta (C-05); aktuální kódy přes `verifyCurrentCode` (M-12). | **Nedotčeno:** jen materiál SE klíčů. **Zasaženo:** vše ostatní ve stejném procesu: master klíč, DB, KEK, soubor trezoru, po odemčení seedy a tichý export, odposlech PINu (C-06). **Invariant zde neplatí.** | **Nedotčeno:** nic, co patří uživateli. **Zasaženo:** master klíč a klíče zařízení (soubory, C-07); vault + keyport, paměť helperu (C-08); screenshot hook (H-11); podvržení helperu (M-15). apssh: plný přístup k účtu OS, host key, heslo v paměti. |
| **(c) Kompromitace jednoho spárovaného zařízení / kontaktu** | Ostatní zařízení: klíče a trezor nedotčeny. **Odvolání z Androidu nefunguje** (H-15). | `revokeDevice` napojen na jádro. Záchrana TOTP přes `.aptotp` nefunguje (H-19). | Je-li to desktop: platí (b) + klon identity do revoke (klíče jsou kopírovatelné). Revokace v GUI chybí. |
| **(d) Krádež zamčeného telefonu / lokální přístup** | **Nedotčeno:** zálohy OS vypnuté, TOTP UI s FLAG_SECURE, HW klíče. **Oslabeno:** po výtahu souborů padne PIN/gesto offline (C-05); backoff závislý na hodinách (M-11); chat v Recents (M-32); KEK bez `setUnlockedDeviceRequired`. | **Nedotčeno:** SE klíče. **Oslabeno:** master klíč a KEK `AfterFirstUnlock` bez access control (M-36); soubory v zálohách (M-38); po „wipe“ zůstávají klíče i trezor (H-20); macOS trezor až 90 s po zámku (L-35). | **Zasaženo:** bez šifrování disku celá historie a identita (C-07); seedy po prolomení PINu; bez auto-locku (H-13); schránka (M-42). **Nedotčeno:** jen `.aptotp`/`.apbackup` chráněné silnou frází (Argon2id). |

**Společné pro všechny platformy, scénář (a):** relay získá metadata (e-maily, IP, graf kontaktů a skupin, podepsané seznamy, zapečetěná registrační TOTP tajemství relaye včetně `totp_key`). Obsah E2E, device_list a přidání zařízení nepodvrhne (s pinem). Zůstává DoS: „account lost“ (M-03), zahlcení (M-04), zastavení failoveru (M-02). Přes distribuci může trojanizovat **nové** instalace (H-07).

**Společné pro všechny platformy, scénář (c):** kontakt je vázán na (device_id, signing_key), nedostane device_list ani přímou cestu; může DoS (L-17, M-09, L-20); odebraný kontakt drží otevřenou relaci (L-01) a přístup přes skupinu (M-10); po zapojení pumpu hrozí únik mezi kontakty (M-05). apssh: grant nikdy nevyprší (M-22); relay nemusí zavřít nohy (L-08).

### 5.2 Incident Response Runbook („Totální kolaps bezpečnostní vrstvy“)

Každý krok uvádí, zda v aktuálním kódu funguje.

**Uživatel**

1. **Okamžité `revoke_device` kompromitovaného zařízení.**
   - Funguje (podle kódu): Apple klient, CLI (`apchat`/`apssh`), apssh Android/Apple.
   - **Nefunguje:** Android APChat (tlačítko je kosmetické, H-15); desktop GUI apchat revokaci nemá. Použijte jiné zařízení nebo CLI.
   - Omezení: relay může revoke přeskočit při chybě Redisu a živé nohy nezavře (L-08); kompromitovaný relay revoke ignoruje, obranou je podepsaný seznam vN+1 na klientech.
2. **Přepnutí na čistý sekundární relay s novým X25519 pinem.**
   - Knihovna sekundár s nezávislým pinem podporuje a kontroluje.
   - **Omezení:** při neshodě pinu na primáru se runner zastaví a sekundár nezkusí, nutné ruční `connect()` (M-02). Desktop apchat nemá pole pro pin ani sekundární relay (H-01, M-01). Android APChat pin neuplatní vůbec (C-02). Pin se při migraci nepřenáší (H-03). Nový pin předávejte mimo relay (QR, osobně).
3. **Záchrana TOTP přes offline `.aptotp` / multi-QR.**
   - Desktop helper: export `.aptotp` je podle kódu implementován (nespuštěno); výchozí cíl je `<vault>.aptotp` vedle trezoru, zvolte umístění mimo profil.
   - **Nefunguje:** Apple export se zahodí a import nemá UI (H-19); Android export nejde z telefonu dostat (M-30).
   - Multi-QR: Android podle kódu implementováno (nespuštěno); Apple kamerou jen jeden rámec, zbytek ručně (M-33). K_qr nezobrazujte v dosahu kamer (M-13).
   - Fráze v nepokrytých písmech může znemožnit import (L-24); používejte generovanou ASCII frázi.
   - Po kompromitaci považujte seedy za vyzrazené a přeregistrujte 2FA u všech služeb.
4. **Kryptografický wipe starého zařízení (`wipeDevice()`).**
   - **Nespoléhejte na hlášku o úspěchu.** Android ignoruje návratový kód (H-15) a při chybě mazání klíčů může DB a bloby nechat (H-04); wipe z Nastavení nechá TOTP aliasy (M-30) a zničí chatovou identitu bez možnosti přenosu. Apple nechá klíče v Keychainu a trezor na disku (H-20). Skartace trezoru není kryptografická (L-23).
   - Do opravy: po wipe aplikaci odinstalovat a zařízení uvést do továrního nastavení.
5. **Desktop do opravy:** vyžadovat šifrování disku (BitLocker/FileVault/LUKS), TOTP trezor na desktopu nepoužívat nebo nastavit dlouhý PIN (až 32 číslic), helper po použití zamykat ručně.

**Provozovatel**

1. Odstavit kompromitovaný relay, rotovat TLS certifikát, `service_key`, `totp_key` a tajnou proxy hlavičku; Redis považovat za vyzrazený (metadata, graf kontaktů).
2. Nasadit čistý sekundár z ověřeného buildu (commit + SHA-256; dnes bez podpisu vydavatele, H-07) a zveřejnit nový pin kanálem mimo relay.
3. Stáhnout distribuci klientů z kompromitované brány; uživatele, kteří instalovali v okně kompromitace, vyzvat k reinstalaci z ověřeného zdroje.
4. Registrační TOTP tajemství relaye považovat za vyzrazená: vynutit novou registraci faktoru.
5. Po incidentu ověřit, že všechna odvolaná zařízení nejsou v uložených seznamech a že nemají živé relace (L-08).

---

## 6. Čistota kódu a segmentace komponent

### 6.1 Shrnutí

**Drží:**
- `ithaca-lib` neobsahuje jména aplikací jako řetězce (výjimka: znakové pole, L-03); závislosti tečou jen aplikace → knihovna.
- apchat a apssh se navzájem nelinkují; CMake vrstvení apchat v2 odpovídá `docs/layers.json`.
- TOTP je odděleno v CMake (`FATAL_ERROR` pojistky), ve Swift Package (targety) i v Android JNI (dvě `.so`).
- `codemap --lint` hlásí 0 chyb pro relay, apchat i apssh; graf importů relaye je acyklický.
- apssh GUI má čisté dělení `GuiController` (stav, vlákna) / `ApsshGuiApp` (kreslení).

**Nedrží:**
- **Preview, fallback a testovací kód v produkčních modulech** (M-39): přímo umožnilo C-03, C-04 a C-09.
- **Copy-paste mezi apchat a apssh** místo sdílených modulů (M-47); kopie se už bezpečnostně rozešly (M-01).
- **Kontrakty přes řetězce:** akce `dispatch_intent` (M-49), kategorie chyb (M-31), názvy událostí (H-16), formáty QR (H-12).
- **Optimistický stav UI předbíhající jádro** (H-21) a duplikovaná doménová logika v klientu (M-52).
- **Monolity:** `APChatCorePort.kt` 2111 ř., `LiveAPChatCoreAdapter.swift` 2260 ř., `service.cpp` 3319 ř., `store.cpp` 3111 ř., `apssh/clients/cli/main.cpp` 1792 ř., `chat_gui_app.cpp` 1260 ř., `relay/ap_relay/store.py` 1151 ř.
- **Dvě generace chatu v jedné binárce** (M-48) a aplikační kód ve jmenném prostoru knihovny (L-37).
- **Izolace vynucená jen linkováním**, ne moduly ani procesy (M-50, C-06, C-08).

### 6.2 Prioritizovaný refaktorizační plán

| Pořadí | Krok | Řeší | Kontrola |
|---|---|---|---|
| **P0** (před jakýmkoli vydáním) | Preview/Fallback adaptéry, demo data a `*ForTest` API přesunout do `src/test`/debug targetů; odstranit výchozí Preview argumenty; fail-closed při selhání načtení jádra | C-09, M-39, M-35 | `nm`/grep Release bez `Preview*`, `Fallback*`, `*ForTest` |
| **P0** | Klienti nesmí vyrábět kryptografické hodnoty ani identifikátory: odstranit `randomHex`, `deriveDeterministicPreviewSafetyHex`, `normalizeOrDeriveHex`; typovaná ID; stav UI jen ze snapshotů (pending + rollback) | C-03, C-04, H-21 | Unit testy s fake portem |
| **P0** | Testovací háčky za build přepínače vypnuté v Release ve všech programech (`APCHAT_ENABLE_TEST_HOOKS`, hooky ithaca::gui, CMake `FATAL_ERROR`) | M-01, H-11, L-29, L-33 | `strings`/CMake test |
| **P1** | Jeden zdroj pravdy pro kontrakt C ABI: tabulka handlerů v jádře, generované konstanty akcí, polí a událostí pro Kotlin/Swift/Python; strukturované chybové domény; kanonický QR formát s parserem v jádře | M-49, M-31, H-16, H-12 | Kontraktový test v CTestu |
| **P1** | Sdílené platformní moduly: `:ap-platform-keys` (Gradle), `APPlatformKeys` (Swift), `ap_jni_keys`, `apps/common/ap_cli`; `device_id` přes `ap_fingerprint`, Low-S jen `ap_p256_der_to_raw64` | M-47 | Společné testovací vektory |
| **P1** | Izolace enklávy na úrovni modulů a procesů: Android `:totp-enclave` + `:totp-contract`; Apple XPC/extension target; desktop sandboxovaný helper | M-50, C-06, C-08 | ArchUnit, `otool -L`, token helperu |
| **P2** | Rozdělit monolity: Android `bridge/port`, `model`, `viewmodel/*`; Apple `APChatContract` + adaptér po doménách; C++ `service_{contacts,invites,groups,reminders,calls,inbound}.cpp`, `chat_store.cpp` + `blob_store.cpp`, `c_api/*.cpp`; desktop `ChatController` + view moduly; `apssh` CLI na moduly | M-39, M-49 | Lint limitu délky souboru |
| **P2** | Legacy v1: CLI přepsat nad `ChatServiceV2`, nebo v1 za `APCHAT_BUILD_LEGACY_V1=OFF` | M-48 | CMake pojistka |
| **P2** | Doménová logika jen v jádře: odstranit `AlarmQueue`, tick připomínek v jádře | M-52 | Test snapshotu |
| **P3** | Relay: podbalíčky `web/control/domain/infra`, vrstvy v `layers.json`, `store.py` podle agregátů, catch-all v `_handle` | L-12 | `codemap --lint` |
| **P3** | Úklid: `apssh::` jmenný prostor, mrtvé řetězce web UI, duplicitní krypto s KAT, `VERSIONS.md`, dokumentace a protokol | L-37, L-22, L-04, I-01 | Lint, CI hash |

---

## 7. Uživatelský komfort a nativní platformy

### 7.1 Co reálně existuje

- **Android:** Kotlin/Compose (`apchat/clients/android`, `apssh/clients/android`), TOTP v procesu `:totp`. Žádný APK ani build skript (G5 NOT_RUN).
- **iOS:** SwiftUI balíček; **není sestavitelný cíl aplikace** (H-17), hodnoty ve sloupci popisují stav kódu.
- **macOS:** dva klienti: SwiftUI balíček (sekundární, holý executable) a C++20 `ithaca::gui` (`apchat`, `apchat-totp-helper`, `apssh gui`).
- **Windows:** jen `ithaca::gui` (ZIP bez podpisu); nativní WinUI klient odstraněn. Na Windows nic nespuštěno.

### 7.2 Matice parity funkcí

P = plně v UI · Č = částečně · J = jen v jádře bez UI · X = chybí. Sloupec macOS: „SwiftUI / ithaca::gui“. Hodnoty vycházejí ze statického čtení kódu, nic nebylo spuštěno.

| Funkce | Android | iOS (SwiftUI) | macOS (SwiftUI / gui) | Windows (gui) | Nález |
|---|---|---|---|---|---|
| Textové zprávy (doručení mezi zařízeními) | Č | Č | Č / Č | Č | C-01: ukládá se jen lokálně |
| Registrace R1 / párování zařízení R2 | X | P | P / P | P | C-02, H-18 (Apple polyká chyby) |
| Relay, pin, připojení | X | P | P / Č | Č | desktop bez pinu a sekundáru (H-01) |
| Diagnostika brány (6 stavů, MITM banner) | Č | P | P / P | P | H-16, M-35 |
| Pozvánka kontaktu / QR / safety code | Č (zavádějící) | Č (zavádějící) | Č (zavádějící, bez skeneru) / Č | Č | C-03, C-04, H-12, M-41 |
| Skupiny | Č | Č | Č / X | X | H-21 |
| Hovory | Č (jen start/hangup) | Č (signalizace) | Č / X | X | H-05: média nikde |
| Přílohy / bloby | J | J | J / X | X | M-51 |
| Připomínky | Č | Č | Č / Č | Č | M-52 |
| Scratchpad | P | P | P / Č | Č | jeden pevný pad na desktopu |
| Mute konverzace | Č (pevně 8 h) | X | X / X | X | H-21 |
| Neviditelnost / presence | Č | P | P / P | P | L-19 |
| Záloha účtu `.apbackup` | X | Č | Č / Č | Č | H-15, M-46 (psaná cesta) |
| Revokace zařízení | X | P | P / X | X | H-15 |
| Wipe | P* | P* | P* / P | P | *H-04, H-20: výsledek nespolehlivý |
| TOTP trezor | P (`:totp`, biometrie, multi-QR) | P (v procesu chatu) | P (v procesu) / P (helper, jen PIN) | P (helper, jen PIN) | C-05, C-06, C-08 |
| Export `.aptotp` | Č (nejde vynést) | X (zahodí se) | X / P | P | M-30, H-19 |
| Biometrie | P | X (mrtvé tlačítko) | X / X | X | M-34 |
| Auto-lock trezoru | P | P (90 s) | P (bez reakce na zámek obrazovky) / X | X | H-13, L-35 |
| HW klíče zařízení | P (Keystore) | P (Secure Enclave) | P / X | X | C-07 |
| Notifikace / push / pozadí | X | X | X / X | X | H-06 |
| Deep linky, sdílení | X | X | X / X | X | M-27 |
| QR skener | P | Č (jednorázový) | X / X | X | M-33, H-12 |
| Lokalizace | X | X | X / X | X | L-28 |
| Přístupnost | X | Č | Č / X | X | M-53 |
| HiDPI, písma mimo latinku | – | – | – / Č | Č | M-43, M-44 |
| Podepsaný instalovatelný balík | X | X | X / X | X | H-08, H-17, M-18 |
| apssh (registrace, zařízení, exec) | P | P | P / P | P | jen jednorázový exec; C-09, M-25 |

### 7.3 Prioritizovaný plán zlepšení

**P0: bez toho produkt není použitelný**
1. Zapojit doručování zpráv (C-01) a transport na Androidu (C-02); do UI skutečný stav doručení.
2. Párování kontaktů výhradně přes jádro, jeden formát QR pro všechny platformy (C-03, C-04, H-12).
3. Pravdivé UI: odstranit „TotpXPC“, „Opus“, falešné „připojeno“ a RTT, falešné úspěchy wipe/revoke/registrace (C-06, H-05, M-35, H-15, H-18).
4. Rozhodnout rozsah v1.0: hovory, přílohy, push a skupiny buď dodělat, nebo z UI odstranit.

**P1: nativní integrace bezpečnostních funkcí**
1. Desktop: úložiště klíčů platformy (Windows NCrypt/TPM/DPAPI, macOS Keychain/Secure Enclave), izolovaný helper, auto-lock, Windows Hello / Touch ID (C-07, C-08, H-13).
2. Android: KEK trezoru vázaný na autentizaci nebo samostatné UID; jádro mimo Activity; trvalý FLAG_SECURE; funkční revoke (C-05, M-27, M-32).
3. Apple: skutečné app targety s entitlements; XPC/extension pro TOTP; `fileExporter`/`fileImporter`; biometrický enroll; mazání Keychainu při wipe (H-17, C-06, H-19, M-34, H-20).
4. Distribuce: podpis vydavatele, Authenticode, notarizace, podepsané APK s připnutým otiskem (H-07, H-08, M-18).

**P2: komfort**
1. Notifikace a běh na pozadí: FCM + kanály, APNs + UNUserNotificationCenter, toast/tray na desktopu; systémové alarmy pro připomínky (H-06, M-52).
2. Dlouhé operace mimo UI vlákno s indikátorem (M-37); systémové dialogy pro soubory; srozumitelné chybové hlášky místo žargonu a kódů (M-46).
3. Kontinuální QR skener na Apple, skener nebo import QR z obrázku na desktopu a macOS (M-33, H-12).
4. First-Run jako skutečná brána; žádné předvyplněné vzorové hodnoty (M-46, M-25).
5. Přílohy přes systémové pickery s průběhem (M-51); deep linky `apchat://invite/…`, `otpauth://` jen do TOTP procesu (M-27).

**P3: dosah**
1. Lokalizace (cs/en) na všech platformách (L-28).
2. Přístupnost: semantics, Dynamic Type, ovládání klávesnicí (M-53).
3. Desktop: HiDPI, fallback fonty, GUI subsystém na Windows, menu a zkratky na macOS (M-43, M-44, L-18, L-35).
4. Vzhled podle systému, volba délky ztlumení, zachování stavu při otočení (M-27, H-21).

---

## Vyvrácené nálezy

Žádná doména nevrátila plně vyvrácený nález (všechna pole `refuted` jsou prázdná). Verifikace vyvrátila nebo opravila tato dílčí tvrzení:

- **D6a-05:** větve `totpEnclave==null` v `TotpVaultScreen` (demo kódy) jsou v produkci nedosažitelné; jediné volání předává nenulový `localEnclave`.
- **D4-14 (b):** import `.aptotp` chybovou hlášku má; tichý je jen Multi-QR import.
- **D3-13:** scénář pro desktop GUI je z velké části vyvrácen UTF-8 manifestem; zůstává pro DLL načtenou cizím hostitelem.
- **D3-05:** mechanismus „druhé volání `deleteStoredKeys` selže“ neplatí (`deleted_` se nastaví před callbackem); živá je cesta bez transportu a zahozená první chyba.
- **X2-02 / D6a-01:** odhad „průvodce se po restartu ukáže znovu“ neplatí; nejspíš se neukáže vůbec.
- **X1-02:** spouštěč „x86_64 zařízení“ je slabý (APK jen `arm64-v8a` se tam nenainstaluje).
- **X1-06:** implementace Low-S jsou dvě, ne tři.
- **X1-13:** čísla „214/492“ a „122/157, 78 %“ se nepodařilo reprodukovat (`Theme.swift` má 489 a 474 řádků).
- **D6a-18:** AGP (8.7.2) a Kotlin (2.0.21) připnuté jsou; nepřipnutá je jen verze Gradle.
- **D5-02:** bez hardening flagu je 507 z 606 řádků FLAGS, ne 593.
- **D2-08:** strom je aktuálně čistý, `relay/.build-src` neexistuje, HEAD je `d758302`; platí jen mechanismus.
- **D6b-12:** `configureRelays` nemá volajícího; větev `manualOverride` je mrtvá, živá vada je jen řádek 975.
- **D6b-17:** výtka „bez třídy ochrany souborů“ je na iOS nadsazená (výchozí je `completeUntilFirstUserAuthentication`).
- **D4-06 / D6a-09 (desktop):** orákulum přes `--ipc-stdio` je nedosažitelné (trezor tam nelze odemknout).
- **D2-05:** tvrzení „build projde“ platí jen pro obejití přes surovou cestu ke knihovně; CMake má tranzitivní pojistku pro helper.
- **Např. D2-01, D6b-07, D6c-04, D6c-07, D6c-11, D5-03, X1-04, X2-09, X2-15** (výčet není úplný; další snížení jsou uvedena u nálezů): priorita po verifikaci snížena. **X2-19:** zvýšena na High.

---

## Omezení revize

**Stav repozitáře**
- HEAD se během revize posunul z `b8ea795` (dirty) na `d758302`; rozdíl se týká build skriptů, `relay/` a `tools/build` (12 souborů). Čísla řádků v `relay/ap_relay/app.py` a `relay/ap_relay/__main__.py` je vhodné přeověřit.
- V 09:07 byl změněn pracovní strom submodulu `deps/ithaca-lib` (36 souborů, +1056/−104); `git status` ho stále hlásí jako modifikovaný. Tento stav nebyl testován žádnou branou.
- `dist/relay/build-info.txt` zaznamenává vzdálený build nad `b8ea795`; neověřeno.

**Nespuštěno / nespustitelné**
- **G5:** žádné Android SDK/NDK/Gradle, žádný APK; `readelf -d` na Android `.so`, `apksigner`, CheckJNI a běh na zařízení (StrongBox, biometrie, `DeadObjectException`) neprovedeny.
- **G6:** 0 vykonaných Swift testů (host bez Xcode); iOS větve (`#if os(iOS)`) nelze zkompilovat; chování Keychainu a Secure Enclave u nepodepsané binárky neověřeno.
- **G7 a Windows obecně:** žádný Windows toolchain; všechny Windows nálezy (M-24, L-31, L-18, M-43, M-42) jsou jen z kódu.
- **G9:** produkční x86_64 obraz nepostaven; výsledky platí pro arm64 variantu s jiným digestem.
- **G4:** jen macOS arm64; binární kontrola helperu v doméně 6c proběhla na buildu starším než `b8ea795`.
- Fuzzing, ASan/TSan, fault-injection VFS, empirický test nulového plaintextu na disku, offline dešifrování trezoru (změřen jen čas KDF), injekce `DYLD_INSERT_LIBRARIES`/ptrace, test hluboce zanořeného JSON: nespuštěno.
- Linux desktop nebyl samostatně testován.
- Žádný GUI klient nebyl spuštěn; matice parity a tvrzení „funguje“ v runbooku vycházejí ze čtení kódu.

**Nečteno nebo čteno jen částečně**
- ithaca-lib: `tls_client.cpp`, `websocket_link.cpp`, `proxy_tunnel.cpp`, `secure_socket.cpp`, `secret_wrap.cpp`, `hash.cpp`, `local_ui/*`, `route.cpp`, `system_proxy.cpp`; z `websocket_codec.cpp` a `http_client.cpp` jen limity.
- relay: `expiry.py`, `stun.py`, `mailer.py`, `events.py`, `secret_box.py`, `admin_console.py` jen grepem.
- apchat jádro: tělo importu/exportu v `apchat/src/v2/migration.cpp` a správnost vlastní Argon2id/BLAKE2b migrační kopie; `apchat/src/v2/store.cpp:1990-2415`; procházení JPEG/PNG/WebP v `media_guard.cpp`; `apchat/src/v2/apchat_c_v2.cpp:2367-2479`; logika hranic slov ve `scratchpad.cpp`.
- TOTP: `apchat_totp_jni.cpp` za řádkem 330 jen grepem; vektory RFC 6238 jednotlivě nekontrolovány; vyloučení trezoru ze záloh na iOS nenalezeno a neověřeno.
- Android: `ApsshApp.kt` a většina `LiveApsshCoreAdapter.kt` jen cíleně; jednotkové testy nespouštěny ani nehodnoceny.
- apssh: reálný běh PAM a `LogonUserW`; mobilní klienty apssh jen přehledově; vyjednaný SSH algoritmus za běhu nezachycen.
- Mockupy `grafika-mockup-html` porovnány jen na úrovni palet.

**Metodická omezení**
- Nálezy bran (GATE-xx, G2/G8/G9-xx) neprošly samostatným verifikačním kolem; jsou označeny UNVERIFIED, pokud je nepotvrdila doménová verifikace.
- Rozpor v datech: G2 hlásí 146 passed, Doména 2 nezávisle 147 passed (jiné prostředí); nevysvětleno.
- Domény 6b a X2 neměly k dispozici druhé čtení (advisor nedostupný).
- Soubory `.env` a `~/.ssh` nebyly čteny (pravidlo prostředí).
- Protokol je v částech Windows/desktop zastaralý; kde požadavek neměl v kódu protějšek, byl hodnocen bezpečnostní cíl, ne technologie.