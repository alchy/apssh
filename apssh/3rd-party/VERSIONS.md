# 3rd-party – cizí závislosti aplikace apssh

Zdrojové kódy leží přímo v této složce a jsou součástí Gitu; nic se nestahuje při překladu ani
skriptem. Soubory se **neupravují**. Ostatní cizí knihovny (Mbed TLS a další) jsou v knihovně
ithaca-lib (`deps/ithaca-lib/3rd-party/VERSIONS.md`). Kopie libssh pochází z ithaca-lib b72683d
(`3rd-party/libssh`), beze změny.

| Knihovna | Verze | Původ | Licence | Co je zkopírováno |
|---|---|---|---|---|
| libssh | 0.12.2 | libssh.org (archiv `https://www.libssh.org/files/0.12/libssh-0.12.2.tar.xz`, SHA-256 `49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f`, podpis GPG klíčem vydání libssh `88A2 28D8 9B07 C2C7 7D0C 7809 03D5 DF8C FDD3 E8E7`) | **LGPL-2.1** (`libssh/COPYING`), části BSD (`libssh/BSD`) | `include/libssh/`, `src/*.c` a `*.h`, `src/external/`, `src/threads/`, `COPYING`, `BSD`, `AUTHORS`, `README`, `README.mbedtls`; bez testů, příkladů, dokumentace a vlastního CMake. Staví se jen s `APSSH_WITH_SSH`, **staticky** do programu `apssh` a sdílené knihovny `apssh` |

## Odkud kopie pochází

- libssh: 0.12.2 stažen 2026-12-13 z oficiálního místa projektu (libssh.org); ověřen kontrolní
  součet SHA-256 i podpis archivu klíčem vydání libssh. Archiv byl rozbalen do prázdné složky mimo
  repozitář a žádný jeho skript se nespouštěl; zkopírovány jsou jen zdrojové soubory, **beze změny**.
  Vlastní CMake libssh se nepoužívá – cíl je v `cmake/Libssh.cmake` aplikace, ručně psaná konfigurace
  a pomocné soubory jsou mimo `3rd-party/` v `src/ssh/libssh/` (`config.h`,
  `libssh/libssh_version.h` – vyplněná šablona `libssh_version.h.cmake` z libssh, proto pod LGPL –,
  `threads_mbedtls.c`). Kryptografii libssh dělá **stejná kopie Mbed TLS jako komponentě `crypto`**;
  sestavení s SSH k její konfiguraci přidává doplněk `src/mbedtls/ithaca_mbedtls_ssh_config.h`
  (zámky vláken, SHA-1, MD5, CTR, zápis klíčů). **Licence:** libssh se linkuje **staticky** do
  programu `apssh` a do sdílené knihovny `apssh` (rozhodnutí uživatele 2026-12-13: zdroje celého
  programu jsou veřejné). LGPL-2.1 §6 to dovoluje, když příjemce dostane text licence, upozornění,
  že program libssh obsahuje, a zdroje celého programu s postupem sestavení na přesném commitu, aby
  si mohl libssh upravit a program slinkovat znovu. Co přesně přiložit: `docs/third_party.md`.
