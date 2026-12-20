# Příručka pro Python vývojáře (`apchat.v2` a `apchat.totp`)

Tato příručka vás během **5 minut** provede integrací koncově šifrovaného komunikátoru **APChat v2** a fyzicky odděleného **2FA TOTP trezoru** do Python aplikací, skriptů, automatizací i testů. Je napsaná tak, aby podle ní mohl bezpečně začít pracovat i juniorní vývojář bez znalosti C++ nebo nízkoúrovňového CFFI.

---

## 1. Architektura v kostce: proč jsou Chat a TOTP oddělené?

Balíček `apchat` poskytuje dva samostatné, čisté moduly s kontextovými manažery (`with`):

| Modul v Pythonu | Sdílená C++20 knihovna | Co zajišťuje |
| :--- | :--- | :--- |
| `apchat.v2` (`ChatServiceV2`) | `libapchat_v2` (`.dylib` / `.so` / `.dll`) | Šifrované SQLite + Blob úložiště (AES-256-GCM VFS, nulový plaintext na disku), podepisování zpráv (ECDSA P-256), QR pozvánky, skupiny, zápisníky, připomínky, očištění příloh (`MediaGuard`) a živé spojení s relay. |
| `apchat.totp` (`TotpVault`) | `libapchat_totp` (`.dylib` / `.so` / `.dll`) | **100 % izolovaná 2FA enkláva** (RFC 6238 TOTP, PIN s OWASP PBKDF2 a exponenciálním odpočtem, zálohy `.aptotp` a offline Multi-QR). Knihovna `libapchat_totp` neobsahuje **žádný** síťový kód, SQLite ani chatový protokol. |

> **Důležité pro zpětnou kompatibilitu:** Původní rozhraní `apchat.ChatService` (v1) zůstává v balíčku zachováno beze změn. Pro všechny nové integrace používejte `apchat.v2.ChatServiceV2` a `apchat.totp.TotpVault`.

---

## 2. Rychlý start za 5 minut

### Krok 1: Sestavení nativních knihoven

V kořeni repozitáře spusťte jednotný build skript:

```bash
./build-apchat.sh build-all
```

Skript přeloží `libapchat_v2`, `libapchat_totp`, desktopové programy `apchat` a `apchat-totp-helper` a ověří všechny testy.

### Krok 2: Nastavení prostředí Pythonu

Potřebujete Python 3.10+ s balíčkem `cffi` (`pip install cffi`). Pokud spouštíte skript přímo ze zdrojového stromu, přidejte `apchat/python` do `PYTHONPATH` — knihovny v `build-apchat/lib/` nebo `dist/apchat/` si Python modul najde **automaticky**:

```bash
export PYTHONPATH="/cesta/k/repozitari/apchat/python"
```

Pokud v produkci ukládáte sdílené knihovny na vlastní cestu, můžete je explicitně určit proměnnými prostředí:

- `APCHAT_V2_LIBRARY=/cesta/k/libapchat_v2.so`
- `APCHAT_TOTP_LIBRARY=/cesta/k/libapchat_totp.so`

---

## 3. Koncově šifrovaný chat (`ChatServiceV2`)

Veřejné rozhraní `ChatServiceV2` pracuje výhradně s běžnými Python typy (`str`, `bytes`, `dict`, `list`) — nikde se nesetkáte se surovými C ukazateli. Při opuštění bloku `with` se služba bezpečně zastaví, zapíše šifrované stránky a uvolní nativní paměť.

### Základní odeslání zprávy a čtení historie

```python
from pathlib import Path
from apchat.v2 import ChatServiceV2

# Vygenerujeme 32bajtovy hlavni sifrovaci klic uloziste.
# V produkci klic ulozte do systemove klicenky (Keychain / SecretService / DPAPI)!
master_key = ChatServiceV2.generate_master_key()

with ChatServiceV2(
    store_dir=Path("./data/chat_store"),
    master_key=master_key,
    profile_dir=Path("./data/chat_profile"),
    primary_relay="relay.example.test:443",
) as chat:
    # Kazdy ucet ma vlastni sifrovanou konverzaci Poznamky (self-notes)
    notes_id = chat.self_conversation_id

    # Odeslani podepsane a zasifrovane zpravy
    sent = chat.send_text(notes_id, "Prvni sifrovana poznamka z Pythonu!")
    print("Ulozeno pod poradovym cislem:", sent["seq"])

    # Nacteni poslednich 20 zprav v konverzaci
    stranka = chat.history(notes_id, limit=20)
    for zprava in stranka["messages"]:
        print(f"[{zprava['seq']}] {zprava['text']}")
```

### Kontakty a QR pozvánky s ověřením 64-hex bezpečnostního kódu

Propojení dvou uživatelů (Alice a Bob) probíhá přes jednorázovou pozvánku (41znakový Crockford Base32 kód s detekcí překlepů CRC-10 + šifrované obálky `box_a` a `box_b`). Obě strany získají identický **64znakový hexadecimální (i formátovaný) bezpečnostní kód (`safety_code`)**:

```python
from apchat.v2 import ChatServiceV2

key_alice = ChatServiceV2.generate_master_key()
key_bob = ChatServiceV2.generate_master_key()

with ChatServiceV2("./data/alice", key_alice) as alice, \
     ChatServiceV2("./data/bob", key_bob) as bob:

    # 1. Alice vytvori pozvanku
    pozvanka = alice.create_invite(name="Alice")

    # 2. Bob si pozvanku overi a prijme ji (kontakt Alice se ihned ulozi u Boba)
    nahled = bob.verify_invite(pozvanka["code"], pozvanka["box_a_hex"])
    print("Safety code (64-hex):", nahled["safety_code_hex"])

    odpoved_boba = bob.accept_invite(pozvanka["code"], pozvanka["box_a_hex"], name="Bob")

    # 3. Alice dokonci pozvanku s odpovedi box_b od Boba
    dokonceno_alice = alice.complete_invite(pozvanka["handle"], odpoved_boba["box_b_hex"])

    # Bezpecnostni kod MUSI byt na obou stranach shodny!
    assert dokonceno_alice["safety_code_hex"] == odpoved_boba["safety_code_hex"]
```

### Bezpečné přílohy (`MediaGuard`)

Metoda `import_attachment` čte soubor streamovaně po 48 KiB blocích mimo hlavní vlákno jádra, automaticky **odstraňuje EXIF / XMP / GPS souřadnice** z fotografií a videí (`JPEG`, `PNG`, `WebP`, `HEIC`, `MP4`) a **odmítá rizikové aktivní formáty** (`image/svg+xml`, `text/html`, `application/xhtml+xml`):

```python
from apchat.v2 import ApchatV2Error

# Fotografii zbavi GPS/EXIF metadat a ulozi po zasifrovanych blocich do BlobStoreV2
vysledek = chat.import_attachment(
    notes_id,
    "./fotka_z_vyletu.jpg",
    mime_hint="image/jpeg",
    caption="Bez GPS souradnic!",
)
blob_id = vysledek["blob"]["blob_id"]

# Desifrovane nacteni primo do pameti (na disku nikdy nelezi otevreny soubor)
cista_data = chat.read_blob(blob_id)

# Pokus o nahrani SVG skonci vyjimkou ApchatV2Error
try:
    chat.import_attachment(notes_id, b"<svg></svg>", mime_hint="image/svg+xml", filename="utok.svg")
except ApchatV2Error as chyba:
    print("Priloha bezpecne odmitnuta:", chyba.code, chyba.category)
```

---

## 4. Izolovaný 2FA TOTP trezor (`TotpVault`)

Modul `apchat.totp` nevyžaduje spuštěný chat ani síť. Trezor je na disku šifrován klíčem odvozeným z PINu (600 000 iterací PBKDF2-HMAC-SHA256 dle OWASP) a chráněn exponenciálním časovým odpočtem po chybném pokusu.

```python
from apchat.totp import TotpBackoffError, TotpError, TotpVault

with TotpVault("./data/moje_2fa.totp.vault") as vault:
    # 1. Prvni vytvoreni trezoru chraneneho ciselnym PINem (6 az 32 cislic)
    if not vault.exists():
        vault.create_pin("482915")
    else:
        vault.unlock("482915")

    # 2. Pridani standardniho otpauth://totp/ uctu (vraci jen metadata bez tajneho seedu!)
    polozka = vault.add_uri(
        "otpauth://totp/ExampleService:jana@example.test"
        "?secret=JBSWY3DPEHPK3PXP&issuer=ExampleService"
    )

    # 3. Vypis aktualnich 6mistnych kodu a zbyvajicich sekund platnosti
    for radek in vault.list_codes():
        print(f"{radek['issuer']} ({radek['account']}): {radek['code']} (zbyva {radek['remaining_sec']} s)")

    # 4. Overeni kodu v konstantnim case primo uvnitr enklavy (bez exportu seedu)
    aktualni_kod = vault.list_codes()[0]["code"]
    assert vault.verify_code(aktualni_kod, entry_id=polozka["id"]) is True

    # 5. Okamzite uzamceni a vynulovani seedu v RAM
    vault.lock()
```

---

## 5. Šifrované zálohování a obnova (`.apbackup` a `.aptotp`)

### Záloha chatu (`.apbackup` — Argon2id 64 MiB + staging kontrola)

Export `.apbackup` probíhá streamovaně po 64 KiB blocích (nikdy nenačítá celou databázi do RAM). Při importu se záloha nejprve rozbalí a kryptograficky ověří (včetně koncové značky `verifyEof` a kontroly integrity SQLite) v dočasném šifrovaném staging adresáři — pokud je heslo chybné nebo je soubor poškozený, **živá databáze zůstane 100 % nedotčena**:

```python
# Export na puvodnim zarizeni (vychozi produkcni Argon2id: 64 MiB, 3 iterace)
chat.export_backup("./zaloha_uctu.apbackup", passphrase="velmi-dlouha-heslova-fraze-pro-obnovu")

# Obnova na novem zarizeni (i pod zcela novym master_key!)
novy_klic = ChatServiceV2.generate_master_key()
with ChatServiceV2("./data/nove_zarizeni", master_key=novy_klic) as novy_chat:
    info = novy_chat.import_backup("./zaloha_uctu.apbackup", passphrase="velmi-dlouha-heslova-fraze-pro-obnovu")
    print("Obnoveno priloh:", info["blobs_imported"])
```

### Záloha TOTP trezoru (`.aptotp` a offline Multi-QR)

```python
with TotpVault("./data/moje_2fa.totp.vault") as vault:
    vault.unlock("482915")

    # Vygenerovani kryptograficky silne 120bitove prenosove fraze (24 znaku Crockford Base32)
    fraze = TotpVault.generate_passphrase()

    # Export do binarniho souboru .aptotp zarovnaneho na bloky 4 KiB (skryva presny pocet uctu)
    zasifrovany_blob = vault.export_aptotp(fraze)

    # Nebo export do offline Base45 Multi-QR ramcu chranenych 6mistnym PINem
    qr_prenos = vault.export_multi_qr(pin6="918273")
    # qr_prenos obsahuje: {"transfer_id": "...", "qr_key_hex": "...", "frames": ["..."]}
```

---

## 6. Bezpečnostní zásady pro vývojáře

1. **Nikdy neukládejte `master_key` ani PIN do Gitu nebo konfiguračních souborů v otevřeném textu.** V desktopových a serverových nástrojích používejte systémové úložiště tajemství (macOS Keychain, Linux Secret Service / `libsecret`, Windows DPAPI).
2. **Vždy používejte blok `with`.** Zajistíte tím okamžité uzamčení trezoru, vynulování klíčů v RAM (`secureZero`) a uvolnění zámku profilu i při vyhození výjimky.
3. **Nikdy nelogujte obsahy zpráv, `passphrase`, PINy ani 6místné TOTP kódy.** Výjimky `ApchatV2Error` a `TotpError` jsou záměrně sanitizované a neobsahují citlivé cesty k souborům ani tajemství.
4. **Ošetřujte `TotpBackoffError` v UI bez opakování smyčkou.** Pokud uživatel zadá chybný PIN, trezor vynutí exponenciální čekání — přečtěte `vault.backoff_remaining_ms()` a zobrazte uživateli zbývající čas.
5. **Nepřekračujte hranici mezi chatem a TOTP.** Potřebujete-li v jedné aplikaci chat i 2FA, držte `TotpVault` v odděleném procesu (například přes `apchat-totp-helper --ipc-stdio`), aby případná chyba na síťové vrstvě nikdy neměla přístup k paměti s TOTP seedy.
