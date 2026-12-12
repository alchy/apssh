# Revize apssh – co chybí pro implementaci kroků 0 → V3 (2026-12-12)

**Stav otázek (průběžně):** vyřešeno **B1** (obal relay: Noise NK + podpis čipem), **B2** (apssh obal:
Noise NN + podpisy čipem), **B3** (katalog zpráv, `docs/protocols/apssh-messages.md`), **B4**
(přesné formáty, uživatelský klíč Ed25519), **B5** (dva klíče v čipu), **B7** a **AM1–AM8**
(odpadají – access-manager je základ relay, vše v Redisu), **upřesnit 21** (potvrzení kódu
bezpečnosti v P4). Otevřené: **B6, B8–B12**, zbytek „upřesnit“ a rozpory.

Revizní agent: virtuální rozpad implementace a otázky. Podklady: design.md, decisions.md,
deferred.md, část K stránky architektura.html, kód access-manageru. On-hold věci (obnovovací klíč,
záložní kódy, R8, panel/ATAP) nejsou brané jako mezery. Revize ještě nezná rozhodnutí o úložišti
access-manageru (B7).

## Blokující

| # | Otázka | Navržená odpověď |
|---|---|---|
| B1 | Konstrukce **obalu relay** (krok 4) | Noise NK s X25519 klíčem služby z `compat`; uvnitř zařízení podepíše hash handshaku čipem (ECDSA P-256) |
| B2 | Konstrukce **apssh obalu** (V2) | Noise XX (X25519), podpis transcriptu čipem, prolog `apssh/1`+id; jeden kód pro oba obaly |
| B3 | **Katalog řídicích zpráv a chyb** (chybí „e-mail potvrzen“, zrušení registrace, `device_add_reject`, „vyřízeno“, nová adresa, příchozí spojení, rozeslání seznamu, `device_info`) | CBOR `{t,id,…}`, odpověď `{re,ok\|err}`; chyby `version, realm_full, realm_locked, bad_code, throttled, expired, denied, peer_offline, rejected`; `docs/protocols/apssh-messages.md` |
| B4 | **Kanonický tvar** otisku a podepsaného seznamu; algoritmus uživatelského klíče (O6) | SHA-256(`"apssh-device/1"`‖0x00‖SEC1 65 B / Ed25519 32 B); seznam = deterministické CBOR `{v,user,realm,devices:[{id,sig_pub,kex_pub,class,name,added}],issued}` + podpis; Ed25519 |
| B5 | Jeden čipový klíč na **podpis i ECDH**? (SE i CNG/TPM je oddělují) | Dva čipové klíče: podpisový (= id) a dohodový, podepsaný podpisovým; oba v seznamu |
| B6 | **Realm relay ↔ realm access-manageru** (`tym`, `archiv` na stránce vs. `apssh` natvrdo) | Realm relay = stejnojmenný realm AM + klíč aplikace; MVP jen `apssh`; další realmy ručně |
| B7 | **Jak relay zakládá uživatele v AM** | (revize: HTTP sidecar) – mezitím rozhodnutí uživatele: převzít kód a nasměrovat na úložiště AM |
| B8 | **Časovače registrace** (TTL 5 min vs. odkaz 30 min) | `reg:<id>` 30 min do POST, po POST 5 min |
| B9 | **Kdo drží SSH server a spouští shell** (B4 říká agent, V3 chce i před přihlášením) | `apssh-svc`; shell s tokenem z `LogonUser` / po PAM; agent jen GUI |
| B10 | **IPC služba ↔ agent**; komu se ukáže P3 při víc přihlášených | pojmenovaná roura s ACL / Unix socket + UID; CBOR zrcadlící L6; všem, první klik |
| B11 | **IP klienta za nginx** a **druhá noha na uzel první** | `X-Forwarded-For` jen z vlastní sítě; uzel v URL nohy `/apssh/v1/leg/<node>/<token>`; S21 |
| B12 | **Datová noha**: vlastní handshake obalu relay, nebo token? | Token stačí; uvnitř rovnou apssh obal |

## Upřesnit (výběr s návrhy)

1. `os_account` při víc účtech OS → účet, který v GUI dokončil registraci, změnitelný.
2. Soubory: `user_key.wrapped`, `devices.cbor`, `list_version` v `device.json` (rozsah stroj).
3. `key_ref` na macOS pod LaunchDaemonem → CryptoKit `dataRepresentation` v souboru; S11.
4. `registration_state`: `unregistered | registering | adding | registered`.
5. `compat`: verze vydání; `min_client` z konfigurace, pravidlo `client ≥ min_client`.
6. `compat` vrací **celý** klíč služby (X25519 pro handshake, Ed25519 pro tokeny); bez rotace v MVP.
7. Krok 3 vs. P1: vybrat jde každý realm (plný/zamčený „jen pro přidání“), slot rozhodne `register`.
8. Limity: registrace/přidání 5/h IP, 3/h e-mail; `compat`/`realms` 60/min IP; neregistrované spojení max. 35 min.
9. URL: `/apssh/v1/{compat,realms,control,leg/…}`, `/reg/<token>`, admin na vlastním portu.
10. Obnova relace tokenem → v MVP vynechat, nový handshake.
11. Druhá registrace téhož e-mailu → nahradí starou.
12. E-mail malými písmeny, jedinečný v realmu.
13. Slot zkontrolovat před `authenticate`; selže-li zápis → `remove_user`.
14. Účet „zakládá se“: TTL 5 min, pak smazat + uvolnit slot + `remove_user`.
15. `need_factor` → jako `denied`.
16. Blokace po 3 kódech na `reg:<id>` i e-mail (i u přidání).
17. Stránky `/reg` generuje uzel relay; QR knihovna (nayuki qrcodegen) v `3rd-party/`; CS/EN podle `Accept-Language`.
18. SMTP v konfiguraci relay; chyba odeslání → audit + hláška.
19. Párovací token `{token_id, device_id, u_…, iat, exp}` Ed25519 klíčem služby; tolerance ±60 s.
20. Víc počítačů online → všem, první rozhodnutí vyhrává.
21. **Bezpečnostní mezera: Mac v P4 neověří, že dostal pravý uživatelský klíč** (napadený relay mu může podstrčit cizí účet). → Mac ukáže kód bezpečnosti, uživatel potvrdí „stejný jako na PC“.
22. Rozesílání seznamu: po každém řídicím spojení a změně; přijmout jen verzi ≥ nejvyšší viděné.
23. „Adresa“ = IPv4 přesně, IPv6 prefix /64.
24. První známá adresa = ta, ze které prošel TOTP (krok 7 / P2).
25. Pravidlo nové IP = vlastnost realmu, v MVP zapnuté pro `apssh`.
26. V SSH jen keyboard-interactive (heslo), identita z apssh obalu – bez čipu v libssh.
27. Blokace 3 hesel v paměti `apssh-svc` na (zařízení, účet).
28. Účet bez hesla → nepřipojí se, info blok varuje.
29. Admin „dva kódy z po sobě jdoucích oken“ přes `/v1/authenticate` nejde (umí jen konzole AM); vznik účtu `relay-admin`.
30. Sjednotit seznam auditních událostí (+ `admin_logout`).
31. L6 API: `client.add_to_account(email)`, `DevicePairing.submit_code`, události `RegistrationEmailConfirmed`, `AddressVerificationRequired`; P3 jako `Request`.

## Rozpory

1. :80 bez TLS (A3 cesta 5, A7) vs. povinné TLS.
2. Registrační okno 5 min (krok 5) vs. odkaz 30 min (mockupy, krok 6).
3. Obsah `register` – pruh vs. rámeček v kroku 5.
4. `purpose="relay-admin"` – AM bere jen `login` / `unlock:<cíl>`.
5. „Dva kódy z po sobě jdoucích oken“ platí v AM jen pro správce AM, ne přes `/v1/authenticate`.
6. **Štítek v autentikátoru**: AM vytvoří `apssh-member-u_…` (files.py:774), ne e-mail – uživatel uvidí `u_…`.
7. Jedna transakce přes víc klíčů vs. Redis Cluster s hash tagem `{u_…}`.
8. `min_client` vs. pravidlo „klient ≥ relay“.
9. Otisk vs. celý klíč služby v `compat`.
10. Milníky: `apssh-svc` v M2, kroky ho potřebují v M1.
11. Kdo drží SSH server (B4 agent vs. V3 před přihlášením).
12. `device.json` bez `u_…`, obaleného klíče, seznamu a verze.
13. Profil `minimal` bez TOTP vs. „nová IP → TOTP“.
14. Výběr realmu (krok 3) vs. „přidat k účtu“ (P1).
15. Část C: „chatu chybí MLS / dopředná bezpečnost“ vs. v11 MLS.
16. Zbytky ATAP a záložních kódů v A7 a E; limit 5 min / 3 kódy patří do R1/R2.
17. Hlavička design.md „v10, 2026-12-10“.
18. Deník: ruční realm bez poznámky „nahrazeno“.
19. Jak vznikají další realmy (`tym`, `archiv`).

## Doplněk: relay zakládá uživatele přímo na svazku access-manageru

Ověřeno v `am/access_manager/files.py`: zápis pod `fcntl.flock(LOCK_EX)` na `<home>/.lock`
(ř. 1407); práva 0600/0700 s `chmod` při každém zápisu; každý zápis zvedne `gen` (cache serveru AM)
a přidá řádek auditu AM; uživatel = `user-<jméno>/` s `totp.secret|uri|txt|issued|paired`.

| # | Otázka | Návrh | Závažnost |
|---|---|---|---|
| AM1 | Přepsat `add_user`/`remove_user` do C++, nebo spouštět převzatý Python v relay? | přepsat jen dvě operace do C++ | blokuje |
| AM2 | Zámek mezi dvěma kontejnery (`flock` neplatí přes NFS/CIFS) | stejný hostitel, bind mount, stejný `flock` na `<home>/.lock` | blokuje |
| AM3 | UID/GID vůči 0600/0700 | relay pod stejným UID/GID jako AM | blokuje |
| AM4 | Co musí zápis udělat, aby ho AM vzal za svůj | soubory `totp.*`, štítek, `groups.json`, `_bump_gen`, audit AM, atomický zápis | blokuje |
| AM5 | Jak poznat změnu formátu úložiště AM | kontrola `GET /v1/version` proti ověřeným verzím, test v CI | upřesnit |
| AM6 | Kdo vlastní převzatý kód | `am_store` v ithaca-lib s odkazem na verzi AM | upřesnit |
| AM7 | Odkud `qr_ttl_days` a `realm_root` | číst konfiguraci AM ze svazku jen ke čtení | upřesnit |
| AM8 | Relay dostává přístup ke všem tajemstvím TOTP realmu – napadený relay = napadené TOTP | přijmout a zapsat do modelu hrozeb; připojit jen podadresář realmu (ověřit, kde je `.lock`) | upřesnit |

Rozpor: spec A7/D2, decisions.md a tabulka „Stavba“ ještě mluví o „pomocníkovi v Pythonu“.
