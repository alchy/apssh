# HANDOVER – stavba apssh (MVP, milník M1)

Předávací zpráva pro implementačního agenta. Stav k 2026-12-13. Návrh je hotový, revidovaný
(kritická revize bezpečnost + vývoj zapracovaná) a rozdělený do dvou repozitářů. Tvůj úkol:
**postavit M1** podle zadání níže. Nic z návrhu nevymýšlej znovu – když zadání nestačí nebo si
odporuje, **zeptej se uživatele** (rozhoduje on), nehádej.

## 1. Kde je zadání (zdroj pravdy)

| Co | Kde |
|---|---|
| **Část A – protokol** (vrstvy L0–L6 `ithaca::apssh`: síť, kryptografie, identita, služba, API pro C++ i Python; řezy R1–R8; komponenty knihovny A11) | `deps/ithaca-lib/docs/apssh/design.md` |
| Katalog řídicích zpráv a chyb | `deps/ithaca-lib/docs/protocols/apssh-messages.md` |
| **Část S** – server `apssh-relay` (Python, access-manager, Redis, nginx, nasazení podle `CONTAINER-RULEZ`, logy, administrace); **B** – aplikace `apssh`; **C** – chat; **D** – repo, spiky, milníky; **E** – model hrozeb | `docs/spec/design.md` |
| Co je **záměrně mimo MVP** (nestavět) | `docs/spec/deferred.md` |
| Návrh v obrázcích krok za krokem (mockupy dialogů, stavy chyb) | `docs/architektura.html`, část **K · Krok za krokem** (zelené rámečky „Rozhodnuto“ = rozhodnutí uživatele) |
| Pravidla pro kontejnery na cílovém hostu | repo `alchy/workbench`, `docs/security.md` (62 pravidel, výklad pravidlo po pravidlu) |
| Základ relay | repo `alchy/access-manager` – kód se převezme do `apssh/relay/` a rozšíří (S) |
| Konvence knihovny | `deps/ithaca-lib/docs/README.md`, `docs/architecture.md`, `docs/guides/file-header.md`, `docs/layers.json` |

## 2. Repozitáře a jak commitovat

- **apssh** (`alchy/apssh`): aplikace (`app/`), relay (`relay/`), dokumentace. `ithaca-lib` je
  **submodul `deps/ithaca-lib`** (`alchy/ithaca-lib`).
- Kód protokolu, kryptografie, sítě a Python vazeb patří do **`ithaca-lib`** (v submodulu);
  aplikace a relay do **apssh**. Po změně v knihovně: commit a push v `deps/ithaca-lib`, pak v apssh
  posunout ukazatel submodulu a commitnout.
- **Pracuj ve větvi** `apssh-m1` v obou repech (do `main` knihovny smí jen koordinátor – pravidlo
  ithaca-lib). Commit a push po každém ucelené kroku; sloučení do `main` až se souhlasem uživatele.
- Zprávy commitů končí řádkem `Co-Authored-By: …` podle tvého prostředí. Žádná tajemství, klíče
  ani lokální nastavení v gitu.

## 3. Pravidla (závazná)

- **Komunikace a dokumentace česky** s diakritikou; **identifikátory anglicky**, celá slova;
  komentáře v kódu česky **bez** diakritiky.
- **Názvy polí vždy celými slovy** – CBOR, JSON, `device.json`, klíče v Redisu (`version`, ne `v`).
- Každý zdrojový soubor má hlavičku `@component`, `@purpose`, `@depends`; lint
  `python3 tools/codemap.py --root . --lint --layers docs/layers.json` musí být čistý; nové
  komponenty zapiš do `docs/layers.json`.
- Vrstvy L0–L6 podle A1: závislost jen o vrstvu níž; **L2, L4 a kodeky L5 bez I/O** (sans-I/O);
  síť a vlákna jen L1 a L6; chyby hodnotou (`Result<T>`), žádné výjimky v knihovně.
- **Python je plnohodnotné API** (A8.5): `apssh`, `apssh.server` (relay), `apssh.crypto`,
  `apssh.testing`; logika protokolu se v Pythonu **nikdy nepíše podruhé**; testy shody C++ = Python.
- **macOS a Windows vždy jako jeden návrh** – stejné chování, rozdíl jen v adaptéru.
- **Zásada E:** napadený relay nesmí nic zmoci (jen dostupnost a metadata). Každý krok proti ní
  zkontroluj.
- Udržuj to **jednoduché** – žádné mechanismy navíc, které zadání nechce.
- Když stavba ukáže, že zadání je špatně: navrhni opravu, nech ji uživatele rozhodnout a zapiš
  ji do zadání (platný stav, žádný deník rozhodnutí).

## 4. Rozsah M1 (MVP)

Mac ↔ PC odkudkoli **přes relay** (443, firemní proxy):

- `ithaca-lib`: L0 (`config`, `log`, `crypto` s identitou v čipu, `osauth`, systémová proxy),
  L1–L6 protokolu, C API, Python balíček a kola (macOS, Windows, Linux).
- `apssh-relay` (Python nad `apssh.server`, Redis – jedna instance, nginx, kontejnery).
- Aplikace `apssh` (GUI, role klient / server / obojí, běh jen v přihlášené relaci): registrace,
  přidání zařízení, nová IP → TOTP, spojení s heslem účtu OS, shell, `exec`, sftp, tunely,
  obrazovka (kodek „apssh dlaždice“), ovládání, Remote Ready, `apssh call` pro
  `ssh`/`git`/VS Code. **Schránka je až v M2.**

M1 se staví ve čtyřech krocích **M1a–M1d** po řezech (ne po vrstvách) – viz `docs/spec/design.md`, D4.

**Nestavět** (deferred): přímé spojení :2022 v LAN, hledání a párování v LAN, zvuk, schránku, odebrání
zařízení a rotaci, obnovu a záložní kódy, přístup před přihlášením, H.264, sjednocení zkratek,
hole punching, UDP media, HTTP/2–3, MLS a chat, disky, Linux aplikaci, telefon.

## 5. Doporučené pořadí

1. **Spiky** (každý = malý program + zápis výsledku do zadání; když spike zadání vyvrátí,
   zastav se a zeptej se): **S11** identita v čipu (2 klíče P-256 v TPM / Secure Enclave, podpis,
   ECDH dohodovým klíčem, oprávnění macOS) · **S20** podpis hashe handshaku · **S23** vazba do
   Pythonu (nanobind vs. cffi, asyncio, kola) · **S6** apssh obal (zlaté vektory) · **S4** libssh
   + mbedTLS · **S9** ConPTY a sftp server na Windows · **S1** heslo OS (místní, Microsoft, Entra
   účty; `ODRecord`) · **S26** soket Redisu mezi rootless účty · **S27** Remote Ready.
2. **Formáty napřed:** `docs/protocols/apssh-messages.cddl` (CDDL) a zlaté vektory (otisky,
   seznam zařízení v deterministickém CBOR, podpisy s kontextem, obalení) – v C++ i Pythonu.
3. **Knihovna zdola:** L0 → L2 (sans-I/O, fuzzing je podmínka vydání) → L4 → L5 kodeky → L1 → L3
   → L6 + C API + Python.
4. **Relay** v `apssh/relay/` nad `apssh.server`, nasazení podle S a `CONTAINER-RULEZ`.
5. **Aplikace** `apssh` po krocích sheetu K (0 → 8 registrace, P1–P4 přidání, V1–V3 spojení,
   A1–A11).

## 6. Bezpečnostní body z revize, které se nesmí ztratit

- Podpisy handshaku: `ECDSA-P256-SHA256(kontext ‖ role ‖ h)`, kontext `apssh/1 relay|e2e`, role
  `init|resp`, r‖s 64 B; odmítnout protějšek = já; volající ověří `target_device_id`; plné sady
  Noise (`Noise_NK_/Noise_NN_25519_ChaChaPoly_SHA256`); verze vyjednaná uvnitř apssh obalu.
- Obalení tajemství jen na dohodový klíč s ověřeným `key_agreement_signature` (`apssh-ka/1`).
- Seznam zařízení: `previous_list_hash`, stejná verze jen se shodnými bajty, `[list_bytes,
  signature]` bez překódování, výměna `(version, hash)` mezi zařízeními, seznam v `hello`.
- Relay: TOTP v Redisu šifrované, `noeviction`, token nohy v prvním rámci (nikdy v URL / logu),
  blokace nikdy jen na e-mail, `X-Apssh-Proxy`, ACL Redisu ze souboru v tmpfs.
- Heslo OS: `LOGON32_LOGON_NETWORK`, blokace v profilu dřív než zamykání OS; `exec` přes roury.
- Remote Ready: pomocník `uiAccess`, spolknout veškerý místní vstup, tajná značka vlastních
  událostí, hlídací proces s pulsem mimo Job Object; Mac: „heslo ihned“ + uspání displeje.

## 7. Prostředí

- Tento počítač: **Windows 11 Pro** (Git Bash i PowerShell). Mac (macOS 26) je druhý stroj –
  co jde ověřit jen na Macu, označ a nech uživatele spustit.
- `ithaca-lib`: CMake 3.22+, C++20, Ninja; `./ithaca-lib-run.sh build|test`; Windows build
  knihovny zatím **nebyl ověřený** (HANDOVER knihovny) – počítej s opravami.
- Relay běží v Linuxu (rootless podman) – lokálně stačí kontejner nebo WSL.
- Repozitáře jsou veřejné: v kódu, testech a dokumentaci jen zástupná jména
  (`relay.example.org`, `tomas@firma.cz`, `PC-pracovna`), žádné skutečné adresy ani e-maily.

## 8. Otevřené

- **O7** externí bezpečnostní posouzení a fuzzing – před vydáním.
- Výsledky spiků mohou otevřít nové otázky – vždy k rozhodnutí uživateli.
