# Python integrace `apssh_app` – příručka pro vývojáře

Balíček **`apssh_app`** (`apssh/python/apssh_app/`) je vysokoúrovňové rozhraní v Pythonu pro
bezpečné spouštění příkazů a správu vzdálených strojů přes end-to-end šifrované (E2EE) relace
protokolu `ap` a vnořený SSH kanál.

Nemusíte vůbec pracovat s nízkoúrovňovým CFFI, ukazateli ani ruční správou vláken – balíček nabízí
standardní Python context managery (`with`), vyhledávání zařízení podle jména a srozumitelné
výjimky.

> **Bezpečnostní zásada:** Veškerá kryptografie (Noise E2EE obálky, podpisy seznamu zařízení ECDSA
> P-256, SSH nad virtuálním proudem a správa tajemství v `SecretBytes`) běží v kompilovaném C++20
> jádře (`libapssh` + dynamická `libssh`). Relay server nikdy nevidí hesla, příkazy ani jejich
> výstup.

---

## 1. Pětiminutový rychlý start

### Požadavky

1. **Python 3.10+** a balíček `cffi`:
   ```sh
   python3 -m pip install cffi
   ```
2. **Přeložená aplikace `apssh`** (vytvoří sdílenou knihovnu `libapssh.dylib` / `libapssh.so` /
   `apssh.dll` a dynamickou `libssh`):
   ```sh
   ./build-apssh.sh build-all
   ```
3. **Cesta k Python modulům** (`apssh/python` a `deps/ithaca-lib/python`):
   ```sh
   export PYTHONPATH="$PWD/apssh/python:$PWD/deps/ithaca-lib/python"
   ```
   *(Pokud běžíte mimo zdrojový strom repozitáře, nastavte navíc proměnnou `APSSH_LIBRARY` na cestu
   ke sdílené knihovně `libapssh.dylib` / `libapssh.so` / `apssh.dll` a `APSSH_ACCESS_HEADER` na
   `include/apssh/apssh_access_c.h`.)*

### Ověření instalace na 3 řádky

> **Důležité pravidlo:** Vždy importujte `apssh_app` **dříve**, než případně použijete `ithaca.ap`.
> Balíček `apssh_app` při importu automaticky nasměruje `ithaca.ap` na sdílenou knihovnu aplikace
> `apssh`, která kromě základního protokolu obsahuje i SSH vzdálený přístup.

```python
import apssh_app

print("SSH vzdaleny pristup dostupny:", apssh_app.access_available())
```

---

## 2. Spuštění příkazu na vzdáleném stroji přes E2EE relaci

Předpokládejme, že máte profil spárovaného zařízení (vytvořený přes `apssh gui` nebo příkazem
`apssh register` / `apssh device-add`) a chcete z Pythonu spustit příkaz na vzdáleném serveru
pojmenovaném `"Server-Praha"`.

```python
import getpass
import apssh_app

# Context manager `with` se postara o odpojeni a ciste uvolneni zamku profilu
with apssh_app.Device(
    "/cesta/k/memu-profilu",
    relay="relay.example.test",
    auto_connect=True,
) as dev:
    # Vypiseme vsechna aktualne dostupna zarizeni v mem uctu
    for peer in dev.online_devices():
        print(f"Online zarizeni: {peer.name} ({peer.device_id.hex()[:12]}...)")

    # Pri prvnim spojeni s cilem zadame pristupove heslo (nikdy jej nepiseme natvrdo do kodu!)
    heslo = getpass.getpass("Pristupove heslo pro Server-Praha: ")

    # Cil muzete zadat jmenem ("Server-Praha"), plnym 64-hex ID, hex prefixem i jako 32B bytes
    vysledek = dev.exec("Server-Praha", "uname -a && uptime", password=heslo)
    del heslo

    if vysledek.ok:
        print("Vystup ze serveru:")
        print(vysledek.stdout_text)
    else:
        print(f"Prikaz skoncil chybou (kod {vysledek.exit_status}):")
        print(vysledek.stderr_text)

    # Druhy prikaz uz heslo NEPOTREBUJE - cil si pamatuje povoleni (grant) v pameti!
    hostname = dev.exec_text("Server-Praha", "hostname")
    print("Jmeno stroje:", hostname.strip())
```

### Co vrací `dev.exec(...)` (`ExecResult`)

Objekt `ExecResult` funguje jako běžný slovník (`dict`) i objekt s atributy:

| Vlastnost / metoda | Typ | Popis |
|---|---|---|
| `vysledek.ok` | `bool` | `True`, pokud příkaz vrátil návratový kód `0` |
| `vysledek.exit_status` | `int \| None` | Návratový kód vzdáleného procesu (`None`, pokud proces skončil signálem) |
| `vysledek.stdout_text` | `str` | Standardní výstup dekódovaný jako UTF-8 |
| `vysledek.stderr_text` | `str` | Chybový výstup dekódovaný jako UTF-8 |
| `vysledek.stdout` / `stderr` | `bytes` | Surové bajty výstupu (např. pro binární data) |
| `vysledek.used_password` | `bool` | `True`, pokud cíl při tomto spojení ověřoval heslo (`False` = prošlo aktivní povolení) |
| `vysledek.host_key_fingerprint` | `str` | Otisk Ed25519 klíče hostitele SSH (`SHA256:...`), ověřený vůči E2EE relaci (žádné TOFU!) |
| `vysledek.output_truncated` | `bool` | `True`, pokud výstup překročil limit `max_output_bytes` (výchozí 16 MiB) |
| `vysledek.raise_for_status()` | `ExecResult` | Vyhodí `CommandExecutionError`, pokud `exit_status != 0` (nebo použijte `check_exit=True`) |

### Asynchronní volání (`asyncio`)

Pokud píšete asynchronní aplikaci (např. FastAPI worker nebo bota), použijte `await dev.exec_async(...)`:

```python
async def zkontroluj_servery(dev: apssh_app.Device) -> None:
    for peer in dev.online_devices():
        res = await dev.exec_async(peer.name, "df -h /", timeout_ms=15000)
        print(peer.name, "->", res.stdout_text.strip())
```

---

## 3. Spuštění cílové služby `AccessService` (stroj, který příkazy přijímá)

Chcete-li v Pythonu napsat agenta nebo službu na cílovém stroji, která přijímá příchozí E2EE SSH
požadavky z ostatních zařízení vašeho účtu, použijte třídu **`apssh_app.AccessService`**.

> **Výchozí stav je bezpečně zakázán (`allow_exec=False`):** Dokud výslovně nenastavíte
> `allow_exec=True`, cíl každou příchozí žádost o příkaz odmítne s chybou `policy_denied`.

S parametrem **`auto_accept=True`** nemusíte psát žádnou vlastní smyčku pro čtení událostí – služba
spustí obslužné vlákno na pozadí a při výstupu z bloku `with` jej automaticky a čistě zastaví:

```python
import time
import apssh_app

with apssh_app.Device(
    "/cesta/k/profilu-serveru",
    relay="relay.example.test",
    auto_connect=True,
) as server_dev:
    # Otevreme sluzbu, povolime vykonavani prikazu a zapneme automaticke prijimani relaci
    with apssh_app.AccessService(server_dev, allow_exec=True, auto_accept=True) as svc:
        info = svc.info()
        print(f"Sluzba bezi pod uctem OS: {info.account}")
        print(f"Otisk SSH klice hostitele: {info.host_key_fingerprint}")
        print(f"Overovac hesla: {info.verifier} (dostupny={info.verifier_available})")

        try:
            while True:
                time.sleep(5)
                print(f"Aktivni spojeni: {svc.info().connections}, udelena povoleni: {len(svc.grants())}")
        except KeyboardInterrupt:
            print("Ukoncuji sluzbu...")
```

---

## 4. Správa oprávnění (grants) a okamžité odvolání přístupu

Po prvním úspěšném zadání hesla získá volající zařízení na cíli **dočasné povolení (grant)** držené
**výhradně v paměti RAM** cílové služby (nikdy se nezapisuje na disk – po restartu služby musí
volající zadat heslo znovu).

Oprávnění lze kdykoli zrušit ze tří míst:

1. **Ze strany volajícího (dobrovolné ukončení po dokončení práce):**
   ```python
   dev.end_access("Server-Praha")
   # Pristi dev.exec("Server-Praha", ...) bude znovu vyzadovat heslo.
   ```

2. **Ze strany cílové `AccessService` (správa povolení na serveru):**
   ```python
   # Vypis aktivnich povoleni
   for grant in svc.grants():
       print("Povoleni ma zarizeni:", grant.device_id.hex(), "od:", grant.granted_at_ms)

   # Okamzite odvolani jednoho zarizeni (podle jmena, hex ID nebo bytes) - zavre i jeho bezici SSH relace!
   svc.revoke("Notebook-Honza")

   # Okamzite odvolani VSECH povoleni
   pocet = svc.revoke_all()

   # Docasne vypnuti spousteni prikazu (take okamzite zrusi vsechna povoleni a ukonci bezici relace)
   svc.allow_exec = False
   ```

3. **Trvalé odebrání zařízení z účtu (`dev.revoke(...)`):**
   ```python
   # Odebrani kompromitovaneho nebo ztraceneho zarizeni z podepsaneho seznamu uctu:
   dev.revoke("Stary-Notebook")
   ```
   Jakmile je zařízení odebráno z účtu, všechny běžící instance `AccessService` na ostatních
   strojích účtu (díky bezpečnostnímu callbacku `pruneToAccountDevices`) **okamžitě zruší jeho
   povolení v paměti a přeruší všechny jeho otevřené P2P i relay SSH relace**.

---

## 5. Ošetření chybových stavů (Best Practices pro juniory)

Všechny chyby v `apssh_app` dědí ze společné třídy **`apssh_app.ApError`**. Konkrétní příčinu
odmítnutí najdete v atributech `err.name` (kategorie chyby) a `err.detail` (přesný strojový kód
důvodu):

```python
import apssh_app
from apssh_app import ApError, CommandExecutionError, VerificationFailedError

try:
    vystup = dev.exec_text(
        "Server-Praha",
        "systemctl is-active nginx",
        password=zadane_heslo,
        timeout_ms=10000,
    )
    print("Stav sluzby:", vystup.strip())

except CommandExecutionError as err:
    # Spojeni i SSH proběhlo v poradku, ale samotny prikaz na serveru vratil nenulovy exit kod!
    print(f"Prikaz vratil kod {err.exit_status}, stderr: {err.result.stderr_text}")

except VerificationFailedError as err:
    # Chyba autentizace nebo kryptografickeho overeni:
    if err.detail == "password_required":
        print("Cil vyzaduje heslo - vyzadejte jej od uzivatele a opakujte volani.")
    elif err.detail == "bad_password":
        print("Zadane heslo nesouhlasi (pozor: 3 spatne pokusy = 15 minut blokace!).")
    elif err.detail == "host_key_mismatch":
        print("KRITICKA CHYBA: SSH klic hostitele neodpovida E2EE relaci!")
    else:
        print(f"Overeni selhalo ({err.name}): {err.detail}")

except ApError as err:
    # Ostatni stavove a sitove chyby:
    if err.name == "Unsupported" and err.detail == "policy_denied":
        print("Cilove zarizeni nema povolene vzdalene prikazy (allow_exec=False).")
    elif err.name == "Busy" and err.detail.startswith("blocked:"):
        sekundy = err.detail.split(":", 1)[1]
        print(f"Zarizeni je docasne zablokovane po chybnych heslech (zbyva {sekundy} s).")
    elif err.name == "NotFound":
        print("Cilove zarizeni je momentalne offline.")
    elif err.name == "Timeout":
        print("Vyprsel casovy limit spojeni nebo behu prikazu.")
    else:
        print(f"Chyba apssh ({err.name}): {err.detail}")
```

### Zlatá pravidla bezpečnosti v Pythonu

1. **Nikdy neukládejte hesla ani TOTP kódy do souborů, proměnných prostředí ani logů.**
2. **Vždy používejte blok `with apssh_app.Device(...) as dev:`**, aby nezůstával viset zámek
   profilu (`Busy`) při neočekávané výjimce.
3. **V automatizovaných testech nikdy nepoužívejte skutečné heslo operačního systému** (opakované
   testy by mohly zamknout váš systémový účet v PAM / Windows) – pro unit a integrační testy slouží
   výhradně `apssh_app.AccessService.for_tests(dev, "testovaci-heslo-123", allow_exec=True)` (dostupné
   pouze ve vývojovém buildu s `-DAPSSH_ENABLE_TEST_HOOKS=ON`).
