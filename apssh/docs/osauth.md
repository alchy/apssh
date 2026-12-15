# `ithaca::osauth` – ověření hesla účtu operačního systému (komponenta `osauth`)

Cíl CMake `ithaca::osauth` (statická knihovna). Staví se jen s volbou `ITHACA_LIB_WITH_APSSH=ON`.
Vrstva L0 protokolu apssh ([apssh/design.md](../apssh/design.md), kap. A2, A8 a A11): adaptéry
systému za jedním portem.

## Účel

Odpovědět na jedinou otázku: **patří toto heslo účtu, pod kterým proces běží?** Potřebuje ji cíl
vzdáleného přístupu ([`apssh_ssh`](apssh_ssh.md)): volající zařízení zadá poprvé heslo účtu, pod
kterým na cíli apssh běží, a teprve pak smí spouštět příkazy.

- **Port `PasswordVerifier`** – jedna metoda `verify(heslo)`; kód nad portem neví, kdo ověřuje.
- **Adaptéry systému** (`systemPasswordVerifier()`):
  - Windows: `LogonUserW` (síťové přihlášení, žádná relace ani profil nevzniká),
  - Linux a macOS: PAM (`pam_authenticate` + `pam_acct_mgmt`), **je-li při sestavení k dispozici**
    hlavička a knihovna PAM; jinak adaptér `none`, který vždy odpoví „ověřit nejde“.
- **Testovací ověřovač** (`TestPasswordVerifier`, vlastní hlavička) – přijme jedno pevné heslo
  zadané testem. Existuje, aby testy nikdy nepotřebovaly skutečné heslo. Hlásí o sobě
  `testOnly() == true`; program `apssh` ho zapnout neumí.

Komponenta ověřuje **jen účet procesu**. Přihlášení pod jiným účtem (které by chtělo práva
služby) neumí a umět nemá.

## Závislosti

- Komponenty `core` (`Result<T>`) a `crypto` (`SecretBytes` – heslo se po použití nuluje).
- Systém: Windows `advapi32`, `secur32`; Linux `libpam` (balík `libpam0g-dev` / `pam-devel` při
  sestavení); macOS PAM ze systému.
- Připojení: `target_link_libraries(muj-cil PRIVATE ithaca::osauth)`.

## Vlákna a real-time

- `verify()` smí volat libovolné vlákno; adaptéry nemají sdílený stav.
- **Nic není `RT-SAFE`**: ověření volá systém a smí trvat sekundy (PAM po špatném hesle záměrně čeká).

## Hlavičky

| Hlavička | Obsah |
|---|---|
| `ithaca/osauth/password_verifier.h` | `PasswordVerifier`, `Verdict`, `VerifyResult`, `Account`, `currentAccount()`, `systemPasswordVerifier()`, `systemPasswordVerifierAvailable()` |
| `ithaca/osauth/test_password_verifier.h` | `TestPasswordVerifier` – jen pro testy |

## Klíčové typy

| Typ | Co dělá |
|---|---|
| `PasswordVerifier::verify(const crypto::SecretBytes&)` | vrací `VerifyResult{verdict, reason}` |
| `Verdict::Accepted` | heslo patří účtu procesu |
| `Verdict::Rejected` | heslo nesouhlasí, nebo se účet přihlásit nesmí – **počítá se jako neúspěšný pokus** |
| `Verdict::Unavailable` | ověřit nejde (chybí adaptér, služba systému neodpovídá) – **není to pokus** |
| `VerifyResult::reason` | `ok`, `empty_password`, `bad_password`, `account_restricted`, `account_locked`, `password_expired`, `no_adapter`, `system_error` – do logu, nikdy uživateli jako nápověda |
| `currentAccount()` | účet procesu: `name`, `domain` (Windows: počítač nebo doména), `qualifiedName()` (`PC\tomas`) |
| `systemPasswordVerifier(options)` | adaptér systému; `options.pam_service` = jméno služby PAM (výchozí `login`) |
| `systemPasswordVerifierAvailable()` | `false` = sestavení nemá adaptér (Linux bez PAM) |
| `TestPasswordVerifier(expected)` | přijme přesně `expected`; `setUnavailable(true)` hraje nedostupný systém; `calls()` počítá ověření |

Pravidla, která drží všechny adaptéry:

- **Prázdné heslo se odmítá dřív, než se systému cokoli pošle** (účet bez hesla tak vzdálený
  přístup neotevře).
- Heslo se nikam nezapisuje: žádný log, soubor, argument ani proměnná prostředí. Kopie pro systém
  (UTF-16 na Windows, odpověď konverzace PAM) se po volání nulují.
- Počet pokusů a zpoždění tu nejsou – hlídá je `apssh_ssh` (`AccessControl`), aby blokace přišla
  dřív, než by účet zamkl systém.

## Co funguje na kterém systému

| Systém | Adaptér | Bez práv správce | Poznámka |
|---|---|---|---|
| Windows (místní účet, doména) | `windows_logon` | ano | běžný uživatel smí ověřit vlastní heslo |
| Windows (účet Microsoft / Entra ID) | `windows_logon` | ano, **pokud má účet heslo** | účet jen s PIN / Windows Hello heslo nemá – ověření vždy selže (viz spike S1 v návrhu apssh) |
| Linux | `pam` | záleží na PAM: `pam_unix` ověří **vlastní** heslo přes pomocníka `unix_chkpwd` i bez práv správce | služba `login` musí existovat v `/etc/pam.d`; jiné moduly (SSSD, LDAP) podle nastavení |
| Linux bez PAM při sestavení | `none` | – | vzdálený přístup heslem nejde, cíl odpoví `verifier_unavailable` |
| macOS | `pam` | ano (`pam_opendirectory`) | služba `login` |

## Chyby

| Kód | Kdy |
|---|---|
| `Internal` | `currentAccount()`: systém jméno účtu nevydal |

`verify()` chybu nevrací – vše nese `Verdict`.

## Příklad

Přeložený příklad je `tests/osauth/example_osauth.cpp` (test `test_osauth_example`); zkráceně:

```cpp
#include <ithaca/osauth/password_verifier.h>

using namespace ithaca;

std::unique_ptr<osauth::PasswordVerifier> verifier = osauth::systemPasswordVerifier();
crypto::SecretBytes password = readPasswordFromUser();          // nuluje se sám
const osauth::VerifyResult result = verifier->verify(password);
if (result.verdict == osauth::Verdict::Accepted) { /* heslo patří účtu procesu */ }
if (result.verdict == osauth::Verdict::Unavailable) { /* ověřit nejde – není to pokus */ }
```

## Testy

`tests/osauth/` (`test_osauth_password_verifier`, `test_osauth_example`): účet procesu, testovací
ověřovač (správné, špatné a prázdné heslo, nedostupnost, počítadlo) a adaptér systému **jen
s prázdným heslem** (odmítá se bez dotazu na systém). Skutečné heslo se v testech nepoužívá a proti
systému se žádné heslo nezkouší – každý pokus by se počítal do zamykání účtu.

## Přenositelnost

Adaptér Windows je ověřen překladem a testy na Windows 11 (MSVC); **skutečné heslo přes
`LogonUserW` zkouší jen ruční živá zkouška** (`apssh listen --allow-exec`). Adaptér PAM je napsaný
podle rozhraní Linux-PAM i OpenPAM a **zatím ověřený jen čtením kódu** – na Linuxu a macOS je třeba
přeložit a pustit testy a živou zkoušku.

## Hooky

Žádné – komponenta nemá uživatelské rozhraní ani služby.

## Co zatím chybí

- Jméno služby PAM v nastavení programu (dnes výchozí `login`).
- Účty Windows bez hesla (jen PIN / Windows Hello): chce jiný způsob prokázání (rozhodnutí
  uživatele, spike S1).
