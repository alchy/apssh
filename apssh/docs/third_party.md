# Cizí knihovny aplikace apssh (`3rd-party/`)

Aplikace apssh má vlastní cizí knihovnu **libssh** (`apssh/3rd-party/libssh/`, verze a původ
v [`3rd-party/VERSIONS.md`](../3rd-party/VERSIONS.md)); ostatní cizí knihovny (Mbed TLS,
nlohmann/json, KCP, doctest) bere z knihovny ithaca-lib
([`third_party.md`](../../deps/ithaca-lib/docs/api/third_party.md)). Cíl CMake definuje `cmake/Libssh.cmake`.

| Alias | Druh | Knihovna | Staví se | Kdo ho smí linkovat |
|---|---|---|---|---|
| `ithaca::3p_libssh` | STATIC | libssh 0.12 (LGPL-2.1) nad `ithaca::3p_mbedtls` | `APSSH_WITH_SSH` | jen komponenta `apssh_ssh` |

## libssh (cíl `ithaca::3p_libssh`)

- **Statická knihovna:** cíl `ithaca::3p_libssh` je `STATIC` – libssh je celá uvnitř programu
  `apssh` a uvnitř sdílené knihovny `apssh` (C API, Python); vedle nich neleží žádný další soubor.
  Sdílená varianta (`apssh-libssh`) už není: znamenala by druhou kopii Mbed TLS a dvě cesty
  sestavení. Volba `APSSH_WITH_SSH` (výchozí `ON`) je jen v projektu `apssh/`; knihovna ithaca-lib
  libssh nezná – sestavení pro relay a apchat libssh vůbec nepřekládají a jejich Mbed TLS se nemění.
- **Symboly ven nejdou:** libssh se překládá s `LIBSSH_STATIC` a skrytou viditelností. Sdílená
  knihovna `apssh` exportuje dál jen `ap_*` a `apssh_*` (Windows: jen funkce s `AP_API`; Linux: seznam
  exportů a `--exclude-libs,ALL`; macOS: seznam exportů) – hlídá to `test_ap_python`
  knihovny pro její sdílenou knihovnu (Linux a macOS přes `nm`).
- Cíl je definovaný v `cmake/Libssh.cmake` ze souborů `3rd-party/libssh/src/*.c` (vlastní CMake
  libssh se nepoužívá, zdrojáky jsou beze změny). Ručně psaná konfigurace je v
  `src/ssh/libssh/config.h` (Windows, Linux, macOS), verze v `libssh/libssh_version.h`.
- **Kryptografie – jedna kopie Mbed TLS:** backend Mbed TLS (`HAVE_LIBMBEDCRYPTO`) nad cílem
  `ithaca::3p_mbedtls`, tedy nad stejnou kopií, jakou používá `crypto` (dvě kopie by se při
  statickém linkování střetly). Sestavení s SSH k jeho konfiguraci přidá doplněk
  `src/mbedtls/ithaca_mbedtls_ssh_config.h` (volbou knihovny `ITHACA_LIB_MBEDTLS_USER_CONFIG`): zámky vláken
  `MBEDTLS_THREADING_C`, SHA-1, MD5, SHA-224, režim CTR, generování prvočísel, zápis klíčů, texty
  chyb. **Komponentě `crypto` nic neubírá a nabídku klienta TLS nemění** – proto v doplňku záměrně
  není režim CBC ani křivka P-521 (TLS by je začal nabízet); SSH je nepotřebuje, komponenta
  `apssh_ssh` nabízí výslovný seznam algoritmů ([apssh-ssh](apssh-ssh.md)).
- **Zámky Mbed TLS:** libssh má jeden generátor náhodných čísel pro všechna spojení, proto Mbed TLS
  potřebuje vlastní zámky. Na Windows je dává knihovní `src/crypto/mbedtls/ithaca_mbedtls_threading.c`
  (`MBEDTLS_THREADING_ALT` nad `SRWLOCK`), jinde pthread. Zapíná je jedno volání
  `ithaca_mbedtls_threading_setup()` – volá ho `crypto` (před `psa_crypto_init`) i napojení libssh;
  provede se jednou za proces a zámky se už neruší. `crypto` si dál zamyká i sama.
- Z libssh se nepřekládá `src/threads/mbedtls.c` (ve verzi 0.12.2 jeho větev pro
  `MBEDTLS_THREADING_ALT` nevrací hodnotu a inicializace knihovny na Windows selže; navíc by zámky
  společné Mbed TLS při `ssh_finalize` zrušil); nahrazuje ho
  `src/ssh/libssh/threads_mbedtls.c`, který také inicializuje PSA Crypto (se
  `MBEDTLS_USE_PSA_CRYPTO` přes ni počítá vrstva PK).
- libssh nečte žádné soubory uživatele: konfigurace `ssh_config`, `known_hosts` ani klíče z `~/.ssh`
  (zpracování konfigurace je vypnuté volbami relace, cesty v `config.h` míří na neexistující složku).

### Licence libssh při statickém připojení (LGPL-2.1, §6)

Rozhodnutí uživatele (2026-12-13): libssh se linkuje staticky; program se neprodává a zdroje jsou
veřejné. LGPL-2.1 to dovoluje (§6), pokud **každý, kdo dostane soubor obsahující libssh** – program
`apssh`, sdílenou knihovnu `apssh` nebo balíček Pythonu s ní – dostane i toto:

| Co | Kde to je / kam to patří |
|---|---|
| **Text licence** LGPL-2.1 | `3rd-party/libssh/COPYING`. Sestavení ho kopíruje vedle programu jako `LICENSE-libssh.txt` (kořen složky sestavení `apssh/`), `cmake --install … --component apssh` do `licenses/LICENSE-libssh.txt`. Šíří se **spolu se souborem** (v archivu ke stažení, vedle programu) |
| **Upozornění**, že program obsahuje libssh a že se na ni vztahuje LGPL-2.1 | soubor „čti mě“ nebo stránka, ze které se program stahuje: „Program obsahuje knihovnu libssh 0.12.2 (© autoři libssh, viz `AUTHORS`), licence GNU LGPL 2.1 – text v `LICENSE-libssh.txt`.“ Kdyby program při běhu vypisoval autorská práva, patří tam i toto (dnes nic takového nevypisuje) |
| **Zdroje libssh** v použité podobě | `3rd-party/libssh/` (beze změny proti vydání 0.12.2, viz `3rd-party/VERSIONS.md`) a naše soubory v `src/ssh/libssh/` |
| **Možnost libssh upravit a program slinkovat znovu** (§6a) | zdroje **celého programu** veřejně na **přesném commitu**, ze kterého soubor vznikl (repozitář aplikace i `ithaca-lib` jako jeho součást), a **postup sestavení** – přesné volby jsou níže. U stahovaného souboru proto vždy uvést odkaz na repozitář a commit (čti mě, stránka stahování; nejlépe i výpis `apssh` o verzi) |
| Podmínky zbytku programu | nesmějí zakazovat úpravu pro vlastní potřebu ani zpětný rozbor kvůli ladění takových úprav (§6). Repozitář zatím nemá vlastní soubor licence – až vznikne, musí s tím počítat |

Zdroje musí zůstat dostupné stejnou cestou jako soubor (stahují-li se ze stejného místa, stačí
odkaz vedle něj). Kdo libssh upraví, nahradí obsah `3rd-party/libssh/` a sestaví znovu:

```sh
cmake -S apssh -B build-apssh -DCMAKE_BUILD_TYPE=Release -DAPSSH_WITH_SSH=ON -DAPSSH_BUILD_TESTS=OFF
cmake --build build-apssh --target apssh    # program: build-apssh/apssh[.exe]
```

Na Windows se pro stahovaný program přidává `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded` (běhová
knihovna C uvnitř programu). Mbed TLS je pod Apache-2.0 (`3rd-party/mbedtls/LICENSE`) – text
licence se přikládá také.

## Známé obezličky

| Knihovna | Problém | Řešení (mimo `3rd-party/`) |
|---|---|---|
| libssh 0.12.2 | `src/threads/mbedtls.c`: větev `MBEDTLS_THREADING_ALT` nevrací hodnotu → `ssh_init` na Windows selže | soubor se nepřekládá, nahrazuje ho `src/ssh/libssh/threads_mbedtls.c` |
| libssh 0.12.2 | kód šifer CBC volá `mbedtls_cipher_set_padding_mode`, kterou Mbed TLS bez režimu CBC nemá | `src/ssh/libssh/mbedtls_missing.c` ji dodává jako funkci vracející chybu; šifry CBC se nenabízejí |
| libssh 0.12.2 | volba `SSH_OPTIONS_FD` bere jen dolních 16 bitů popisovače a soket při `ssh_disconnect` nezavírá | klient popisovač nad 65535 odmítne; soket zavírá most komponenty `apssh_ssh` (`src/ssh/bridge.h`) |
