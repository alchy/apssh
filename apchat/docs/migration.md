# Specifikace exportu TOTP a migrace konfigurace `apchat` mezi zařízeními

Závazný návrh pro **export/migraci TOTP trezoru (`libapchat_totp`)** a **kompletní migraci konfigurace `apchat`** ze starého telefonu na nový – v plném souladu se **Zákonem 2** (nedůvěryhodný relay), architekturou `apchat` v2 (`SQLite + 4 KiB AES-256-GCM VFS`, `blobs/` 48 KiB AEAD) a **fyzickým i procesovým oddělením enklávy `libapchat_totp`**.

---

## 1. Kryptografická realita HW čipu (`DeviceKeys`) a limit 1 zařízení

- **Klíče zařízení (`signing_key_ref`, `key_agreement_key_ref`) v Secure Enclave / StrongBoxu / TPM se NIKDY neexportují.** Nový telefon vygeneruje vlastní novou HW identitu (`device_id_new`).
- **Identitu účtu (`user_fp`) nese `user_private_key`** (ECDSA P-256, uložený zabalený pod dohodovým klíčem čipu). Při migraci starý telefon po biometrice `user_private_key` přenese chráněným kanálem a nový telefon ho okamžitě zabalí do **svého** HW čipu.
- **Atomická výměna při limitu 1 zařízení (`realm.apchat.max_devices = 1`):**
  - Nový telefon teprve po kompletním a ověřeném uložení všech dat podepíše nový `device_list` (`version = V + 1`, `previous_list_hash = SHA-256(list_bytes_V)`, `devices = [device_new]`) a pošle jej na relay.
  - Relay ověří podpis proti `user_public_key`, odpojí `device_old` a aktivuje `device_new` – bez potřeby dočasného migračního okna na relayi.
  - **Kontakty se nemusí znovu párovat přes QR:** `user_fp` zůstává stejný, kontakty ověří `device_list` (v+1) proti připnutému `user_public_key` (od relay i E2E přes `list_state`/`list`) a plynule přepnou na `device_new`.

---

## 2. Export a migrace TOTP trezoru (`libapchat_totp` – striktně odděleno od chatu)

Veškeré exporty i importy běží **výhradně uvnitř izolované TOTP enklávy** (`:totp` / XPC / AppContainer / Swift `CryptoKit`) – síťový proces `apchat` nikdy nevidí seedy, přenosovou frázi ani `.aptotp`.

### Varianta A – Zašifrovaný soubor `.aptotp` (offline záloha & AirDrop / USB)
- **Hlavička (50 B, celá jako AAD pro AES-256-GCM):** `magic("APTOTP\x00\x01" 8 B) ‖ kdf_id(0x01 Argon2id) ‖ aead_id(0x01 AES-256-GCM) ‖ mem_kib(65536) ‖ iter(3) ‖ par(1) ‖ flags(bit0=padded) ‖ salt(16 B) ‖ nonce(12 B)`.
- **KDF & přenosová fráze:** `Argon2id(passphrase_utf8_nfc, salt, m=64 MiB, t=3, p=1, key_len=32)`. Nikdy jen 6místný PIN – výchozí generovaných **6 slov (EFF)** nebo **24 znaků Crockford Base32** (`XXXX-XXXX-...`), vlastní heslo min. **12 znaků**.
- **Payload:** deterministické CBOR (`entries` se stabilním `id` pro deduplikaci) s **paddingem na násobek 4 KiB** (velikost souboru neprozradí počet účtů).

### Varianta B – Přímý offline QR / multi-QR export (telefon → telefon bez souborů)
- **Dvoufázové předání klíče (obrana proti kameře nad hlavou):** klíč oddělený od datových rámců + kombinace s krátkým 6místným vizuálním PINem mimo QR (`K_final = HKDF-SHA256(K_qr, salt=transfer_id, info="totp-qr-v1" ‖ pin)`).
- **Multi-QR sekvence (1–50 účtů):** celý CBOR balík (volitelně raw `deflate`, tvrdý limit po dekompresi ≤ 64 KiB) šifrovaný 1× AES-256-GCM, rozdělený do Base45 QR rámců (ECC M, ~240–300 B/rámec, 3–4 fps; 1–3 účty = 1 QR, 50 účtů = ~10–15 QR).

### Varianta C – Standardní `otpauth://` QR pro jednotlivý účet
- Vyžaduje čerstvou biometriku, viditelné varování *„nezašifrovaný klíč“*, `FLAG_SECURE` / skrytí v přepínači a automatické skrytí po **30 s**.

---

## 3. Migrace celé konfigurace `apchat` (bez TOTP!)

- **Přenáší se:** identita účtu (`user_private_key`, `user_fp`, `relay` + připnutý `service_key`, `device_list`), celá `apchat.db` (kontakty + piny + vlastní atributy + viditelnost, skupiny + `group_roster`, scratch-pady + revize, podepsaná historie + `have` vektory + archiv historických klíčů vlastních zařízení), nastavení aplikace a **volitelně `blobs/`** (přepínač s velikostí, ověřeno `SHA-256`).
- **NIKDY se nepřenáší:** HW klíče starého čipu (`DeviceKeys`), `apchat.totp.vault`, push tokeny, `-wal`/`-shm`, `.part` soubory, lokální zámky a logy.
- **Dvě cesty přenosu:**
  1. **Lokální Wi-Fi / P2P + jednorázový QR (doporučeno pro výměnu telefonu):** Noise `IKpsk2`/`XXpsk3` s 256b jednorázovým PSK z QR (imunní vůči MITM i na veřejné Wi-Fi, bez relay, streamování s konstantní RAM ~2 MiB).
  2. **Zašifrovaný streamovaný soubor `.apbackup` (USB / AirDrop / Disaster Recovery):** hlavička `APBKUP\x00\x01`, Argon2id (`64 MiB, t=3, p=1`), 64 KiB AES-256-GCM chunky s `nonce_i = base_nonce XOR uint96_be(i)` a `AAD_i = SHA-256(header) ‖ i ‖ is_final_chunk`.

---

## 4. Krok za krokem UX průvodce (1 → 5)

1. **Nový telefon:** *„Už mám účet → Přenést ze starého telefonu“* (vygeneruje nové HW `DeviceKeys` a nastaví biometriku).
2. **Spárování QR:** starý telefon po biometrice zvolí, zda přenést i `blobs/`, a zobrazí QR kód (nebo vyexportuje `.apbackup`).
3. **Přenos a atomická aktivace:** nový telefon ověří a zapíše data do HW-šifrovaného úložiště, podepíše `device_list` (v+1) a aktivuje účet u relay; starý přejde do stavu *„Přeneseno (odpojeno)“*.
4. **Samostatná migrace TOTP:** v záložce **TOTP** (izolovaná enkláva) proběhne QR / `.aptotp` přenos + **vizuální kontrola shody prvního 6místného kódu** na obou telefonech (ověřuje i čas).
5. **Bezpečný wipe starého telefonu:** až po ověření na novém telefonu uživatel potvrdí *„Bezpečně vymazat toto zařízení“* → **kryptografická skartace všech klíčů v HW čipu** + smazání `apchat.db`, `blobs/`, `apchat.totp.vault`, odhlášení push tokenu a vynulování RAM.

---

## 5. Model hrozeb (zkráceně)
- **Ukradený `.aptotp` / `.apbackup`:** Argon2id 64 MiB + povinná silná fráze + AEAD s AAD hlavičky a `is_final_chunk` + 4 KiB padding.
- **Odposlech Wi-Fi:** Noise s 256b jednorázovým PSK z optického QR.
- **Kamera nad hlavou u TOTP QR:** oddělený klíč + 6místný vizuální PIN mimo QR.
- **Pád uprostřed migrace:** atomický staging – starý telefon zůstane 100 % aktivní, dokud nový nepodepíše `device_list` (v+1).
- **Ztráta starého telefonu (Disaster Recovery):** obnova z offline `.apbackup` + `.aptotp` podepíše `device_list` (`V_curr + 1`) a okamžitě odvolá ztracený telefon u relay i kontaktů.
