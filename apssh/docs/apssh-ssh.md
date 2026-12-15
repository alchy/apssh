# apssh – SSH uvnitř relace (vrstva L3), verze 1

Závazný popis toho, co teče **uvnitř relace mezi zařízeními** s aplikací `apssh` (pole `application`
zprávy `connect`, [`apssh-messages.md`](../../deps/ithaca-lib/docs/protocols/apssh-messages.md)): krátká úvodní výměna a za ní běžný
protokol SSH-2. Vše v tomto dokumentu je uvnitř apssh obalu
([`apssh-protocol.md`](../../deps/ithaca-lib/docs/protocols/apssh-protocol.md), kap. 5) – relay vidí jen šifrované rámce.
Návrh a důvody: [`apssh/design.md`](../../deps/ithaca-lib/docs/apssh/design.md), A5 (L3). Implementace: komponenta
[`apssh_ssh`](apssh_ssh.md).

## 1. Proč úvodní výměna

SSH se spoléhá na to, že klient zná klíč hostitele předem (`known_hosts`), nebo mu při prvním
spojení uvěří. apssh žádné „uvěřit při prvním použití“ nemá: obě zařízení se už **vzájemně ověřila
apssh obalem** (klíče zařízení z podepsaného seznamu zařízení účtu). Úvodní výměna tuto důvěru
přenese na SSH: cíl pošle svůj klíč hostitele ověřeným kanálem a volající pak v SSH přijme
**jen přesně tento klíč**. Klíč hostitele SSH tak nemusí být nikde předem uložen a smí se kdykoli
změnit.

## 2. Úvodní výměna

Čísla jsou **big-endian**, texty ASCII bez koncové nuly.

Volající → cíl (10 B):

| Bajty | Pole | Hodnota |
|---|---|---|
| 8 | značka | `"apsshssh"` |
| 1 | verze | `1` |
| 1 | příznaky | `0` (vyhrazeno; cíl neznámé bity ignoruje) |

Cíl → volající (12 B + klíč):

| Bajty | Pole | Hodnota |
|---|---|---|
| 8 | značka | `"apsshssh"` |
| 1 | verze | `1` |
| 1 | stav | `0` = v pořádku, `1` = verzi volajícího cíl neumí, `2` = cíl vzdálený přístup nepovoluje |
| 2 | délka klíče `n` | `0` při stavu ≠ 0; jinak 1–1024 |
| `n` | klíč hostitele | veřejný klíč jako řádek OpenSSH bez komentáře: `"ssh-ed25519 "` ‖ base64 |

Pravidla:

- Cíl čeká na 10 B volajícího; jiná značka = konec relace bez odpovědi. Jiná verze = odpověď se
  stavem `1` a konec.
- Při stavu ≠ 0 obě strany relaci zavřou; SSH nezačne.
- Při stavu `0` následuje **hned** proud SSH-2 (RFC 4253) v obou směrech – první bajty jsou
  identifikační řádky `SSH-2.0-...`.
- Typ klíče hostitele je ve verzi 1 vždy `ssh-ed25519`. Volající jiný typ odmítne.

## 3. SSH

| Věc | Pravidlo |
|---|---|
| Algoritmy | obě strany nabízejí jen: výměna klíče `mlkem768x25519-sha256`, `curve25519-sha256`, `curve25519-sha256@libssh.org`; šifry `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`; MAC (u těchto šifer se nepoužije) `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com` |
| Klíč hostitele | volající nabízí jen `ssh-ed25519` a po výměně klíčů porovná klíč serveru s řádkem z úvodní výměny **bajt po bajtu**; neshoda = konec spojení dřív, než odejde heslo |
| Jméno uživatele | cíl ho ignoruje; účet je vždy ten, pod kterým na cíli apssh běží |
| Metoda `none` | uspěje, má-li volající zařízení na cíli **povolení** (už dřív zadalo heslo); jinak cíl nabídne `keyboard-interactive` |
| Metoda `keyboard-interactive` | jedna výzva bez zobrazení (`"Password for <účet>: "`), odpověď = heslo účtu operačního systému v UTF-8 |
| Jiné metody (`password`, `publickey`, …) | cíl odmítá |
| Zpráva před odmítnutím (`SSH_MSG_USERAUTH_BANNER`) | `"apssh:blocked:<sekund>"` = dvojice zařízení × účet je blokovaná ještě tolik sekund; `"apssh:unavailable"` = cíl heslo neumí ověřit; `"apssh:account:<důvod>"` = systém cíle účet odmítl jinak než špatným heslem – `account_locked` (účet je zamčený), `password_expired` (heslo nebo účet vypršel), `account_restricted` (účet se takto přihlásit nesmí); volající hlásí důvod, ne „špatné heslo“ |
| Kanál `session`, žádost `exec` | příkaz je text pro shell účtu; stdout a stderr jdou odděleně (`SSH_MSG_CHANNEL_DATA` / `EXTENDED_DATA` typu 1), vstup příkazu z dat kanálu, konec vstupu `SSH_MSG_CHANNEL_EOF`; návratový kód v `exit-status` |
| Kanál `session`, žádost `subsystem` se jménem `access-end@apssh` | cíl zruší povolení volajícího zařízení, pošle `exit-status` 0 a kanál zavře |
| Kanál `session`, žádosti `pty-req` a `shell` | interaktivní shell účtu na pseudoterminálu (Windows PowerShell na ConPTY, jinde přihlašovací shell `-l`); `TERM` z `pty-req` (jen písmena, číslice a `._+-`, jinak `xterm-256color`); vstup a výstup jako data kanálu, `window-change` mění velikost, na konci `exit-status`. Když volající kanál zavře nebo odejde, shell končí |
| `env`, `shell` bez `pty-req`, jiné subsystémy (sftp), přesměrování portů, další typy kanálů | cíl ve verzi 1 odmítá (`SSH_MSG_CHANNEL_FAILURE` / `OPEN_FAILURE`) |

Návratový kód: příkaz, který cíl neumí spustit, končí kódem `126` a hláškou na stderr. Kód mimo
0–255 (pád procesu na Windows) se hlásí jako `255`.

## 4. Heslo a povolení

- Heslo teče **jen uvnitř SSH** (které je uvnitř apssh obalu). Mimo SSH – v úvodní výměně, v řídicích
  zprávách, v logu – se nikdy neobjeví.
- Po prvním správném hesle má volající **zařízení** povolení: další spojení projdou metodou `none`.
  Povolení je jen v paměti cíle; končí žádostí `access-end@apssh`, odvoláním na cíli nebo koncem
  služby cíle.
- Špatná hesla se počítají na dvojici **volající zařízení × účet**: třetí špatné heslo dvojici na
  15 minut zablokuje. Během blokace cíl heslo vůbec neověřuje. Počítadla přežijí restart cíle.
  Ověření hesla a započtení výsledku je pro dvojici jeden krok: souběžná spojení téže dvojice se
  ověřují jedno po druhém, takže limit tří pokusů platí i pro paralelní pokusy. Odmítnutí s důvodem
  `account_*` / `password_expired` se počítá jako pokus.
- „Heslo nejde ověřit“ (cíl nemá ověřovač) se jako pokus nepočítá.

## 5. Log

Události vrstvy L3 jsou v katalogu [`apssh-log-events.md`](../../deps/ithaca-lib/docs/protocols/apssh-log-events.md) (kanál
`apssh.session`): `ssh_started`, `ssh_authentication_requested`, `ssh_authenticated`,
`ssh_authentication_failed`, `access_granted`, `access_ended`, `access_blocked`, `channel_opened`,
`exec_started`, `exec_finished`, `channel_closed`. Heslo, text příkazu ani jeho výstup se nelogují.
