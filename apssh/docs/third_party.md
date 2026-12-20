# Cizí knihovny aplikace apssh (`3rd-party/`)

Aplikace apssh má vlastní cizí knihovnu **libssh** (`apssh/3rd-party/libssh/`, verze a původ
v [`3rd-party/VERSIONS.md`](../3rd-party/VERSIONS.md)); ostatní cizí knihovny (Mbed TLS,
nlohmann/json, KCP, SDL3, Dear ImGui, doctest) bere z knihovny ithaca-lib
([`third_party.md`](../../deps/ithaca-lib/docs/api/third_party.md)). Cíl CMake definuje `cmake/Libssh.cmake`.

| Alias | Druh | Knihovna | Staví se | Kdo ho smí linkovat |
|---|---|---|---|---|
| `ithaca::3p_libssh` | SHARED | libssh 0.12 (LGPL-2.1) nad `ithaca::3p_mbedtls` | `APSSH_WITH_SSH` | jen komponenta `apssh_ssh` |

## libssh (cíl `ithaca::3p_libssh`)

- **Dynamická (sdílená) knihovna dle LGPL-2.1 §6b:** cíl `ithaca::3p_libssh` se staví jako `SHARED`
  s `OUTPUT_NAME ssh`, takže vznikne samostatná dynamická knihovna `libssh.dylib` (macOS),
  `libssh.so` (Linux) nebo `ssh.dll` (Windows). Program `apssh`, sdílená knihovna `libapssh`
  (`apssh.dll` / `libapssh.so` / `libapssh.dylib`) i C++ testy ji linkují dynamicky přes relativní
  cesty `RPATH` (`@loader_path` a `@loader_path/lib` na macOS; `$ORIGIN` a `$ORIGIN/lib` na Linuxu;
  složka programu na Windows), takže ji za běhu najdou bez nastavování `DYLD_LIBRARY_PATH` nebo
  `LD_LIBRARY_PATH` jak ve složce sestavení `build-apssh/`, tak ve výstupní distribuční složce
  `dist/apssh/`. Volba `APSSH_WITH_SSH` (výchozí `ON`) je jen v projektu `apssh/`; knihovna
  ithaca-lib libssh nezná – sestavení pro relay a apchat libssh vůbec nepřekládají.
- **Řízený export symbolů:** `libssh` se překládá se skrytou výchozí viditelností
  (`C_VISIBILITY_PRESET hidden`; na Windows s `LIBSSH_EXPORTS` a na Linuxu s `--exclude-libs,ALL`),
  takže exportuje výhradně své veřejné funkce `LIBSSH_API` a neexportuje žádné interní symboly Mbed TLS.
  Sdílená knihovna `apssh` (`libapssh`) exportuje dál výhradně `ap_*` a `apssh_*`.
- Cíl je definovaný v `cmake/Libssh.cmake` ze souborů `3rd-party/libssh/src/*.c` (vlastní CMake
  libssh se nepoužívá, zdrojáky jsou beze změny a bez SFTP, SCP, pcap, zlib, GSSAPI a DH-GEX). Ručně
  psaná konfigurace je v `src/ssh/libssh/config.h` (Windows, Linux, macOS), verze v
  `libssh/libssh_version.h`.
- **Kryptografie – Mbed TLS:** backend Mbed TLS (`HAVE_LIBMBEDCRYPTO`) nad cílem
  `ithaca::3p_mbedtls` s doplňkem konfigurace `src/mbedtls/ithaca_mbedtls_ssh_config.h`
  (volbou knihovny `ITHACA_LIB_MBEDTLS_USER_CONFIG`): zámky vláken `MBEDTLS_THREADING_C`, SHA-1,
  MD5, SHA-224, režim CTR, generování prvočísel, zápis klíčů, texty chyb. **Komponentě `crypto` nic
  neubírá a nabídku klienta TLS nemění** – proto v doplňku záměrně není režim CBC ani křivka P-521;
  komponenta `apssh_ssh` nabízí výslovný seznam silných algoritmů ([apssh-ssh](apssh-ssh.md)).
- **Zámky Mbed TLS:** libssh má jeden generátor náhodných čísel pro všechna spojení, proto Mbed TLS
  potřebuje vlastní zámky. Na Windows je dává knihovní `src/crypto/mbedtls/ithaca_mbedtls_threading.c`
  (`MBEDTLS_THREADING_ALT` nad `SRWLOCK`), jinde pthread. Zapíná je volání
  `ithaca_mbedtls_threading_setup()` při inicializaci.
- Z libssh se nepřekládá `src/threads/mbedtls.c` (ve verzi 0.12.2 jeho větev pro
  `MBEDTLS_THREADING_ALT` nevrací hodnotu a inicializace knihovny na Windows selže; navíc by zámky
  při `ssh_finalize` zrušil); nahrazuje ho `src/ssh/libssh/threads_mbedtls.c`, který také
  inicializuje PSA Crypto (`psa_crypto_init()`).
- libssh nečte žádné soubory uživatele: konfigurace `ssh_config`, `known_hosts` ani klíče z `~/.ssh`
  (zpracování konfigurace je vypnuté volbami relace, cesty v `config.h` míří na neexistující složku).

### Licence libssh při dynamickém připojení (LGPL-2.1, §6b)

Knihovna `libssh` (GNU LGPL-2.1) je připojena jako **samostatná dynamická (sdílená) knihovna** dle
**LGPL-2.1 §6b** (mechanismus sdílené knihovny operačního systému). Každá produkční distribuce
(`dist/apssh/` vytvářená příkazem `./build-apssh.sh build-all prod` nebo `.\build-apssh.ps1 build-all prod`)
obsahuje vedle sebe:

| Soubor v `dist/apssh/` | Význam |
|---|---|
| `apssh` / `apssh.exe` | program příkazové řádky a nativního desktopového okna (`apssh gui`) |
| `libapssh.dylib` / `libapssh.so` / `apssh.dll` | sdílená knihovna C API (`ap_*` + `apssh_*`) pro integrace a Python balíček `apssh_app` |
| `libssh.dylib` / `libssh.so` / `ssh.dll` | dynamicky linkovaná knihovna `libssh` 0.12.2 (LGPL-2.1) |
| `LICENSE-libssh.txt` | plný text licence GNU LGPL-2.1 (`3rd-party/libssh/COPYING`) |

Splnění podmínek LGPL-2.1 §6b:

1. **Výměna sdílené knihovny uživatelem (§6b):** uživatel může soubor `libssh.dylib` / `libssh.so` /
   `ssh.dll` ve složce s programem nahradit vlastní upravenou, rozhraním kompatibilní verzí
   knihovny `libssh` 0.12, aniž by musel přelinkovat program `apssh` nebo knihovnu `libapssh`.
2. **Text licence a upozornění:** soubor `LICENSE-libssh.txt` se vždy šíří ve stejné složce vedle
   binárních souborů. V průvodní dokumentaci ke stažení uvádějte:
   *„Program využívá dynamicky připojenou knihovnu libssh 0.12.2 (© autoři libssh, viz `AUTHORS`),
   šířenou pod licencí GNU LGPL 2.1 – text licence je přiložen v `LICENSE-libssh.txt`.“*
3. **Zdrojové kódy použité verze libssh:** přesné zdrojové soubory použité ke stavbě sdílené knihovny
   jsou v `apssh/3rd-party/libssh/` (vydání 0.12.2, viz `3rd-party/VERSIONS.md`) a lepidlo pro Mbed TLS
   v `apssh/src/ssh/libssh/`. Samostatné přeložení pouze dynamické knihovny `libssh`:

```sh
cmake -S apssh -B build-apssh -G Ninja -DCMAKE_BUILD_TYPE=Release -DAPSSH_WITH_SSH=ON -DAPSSH_BUILD_TESTS=OFF
cmake --build build-apssh --target ithaca_3p_libssh
# vystup: build-apssh/lib/libssh.dylib (macOS), build-apssh/lib/libssh.so (Linux) nebo build-apssh/ssh.dll (Windows)
```

Mbed TLS je šířeno pod licencí Apache-2.0 (`deps/ithaca-lib/3rd-party/mbedtls/LICENSE`).

## Známé obezličky

| Knihovna | Problém | Řešení (mimo `3rd-party/`) |
|---|---|---|
| libssh 0.12.2 | `src/threads/mbedtls.c`: větev `MBEDTLS_THREADING_ALT` nevrací hodnotu → `ssh_init` na Windows selže | soubor se nepřekládá, nahrazuje ho `src/ssh/libssh/threads_mbedtls.c` |
| libssh 0.12.2 | kód šifer CBC volá `mbedtls_cipher_set_padding_mode`, kterou Mbed TLS bez režimu CBC nemá | `src/ssh/libssh/mbedtls_missing.c` ji dodává jako funkci vracející chybu; šifry CBC se nenabízejí |
| libssh 0.12.2 | volba `SSH_OPTIONS_FD` bere jen dolních 16 bitů popisovače a soket při `ssh_disconnect` nezavírá | klient popisovač nad 65535 odmítne; soket zavírá most komponenty `apssh_ssh` (`src/ssh/bridge.h`) |
