# Klíče Redisu relay

Jediné místo, kde se klíče skládají, je `ap_relay/keys.py`. Identifikátory
(zařízení, registrace, párování, relace) jsou v klíčích jako hex malými písmeny.
Tokeny (odkaz registrační stránky, token datové nohy) se do klíče dávají jen
jako SHA-256 – výpis Redisu nedá platný odkaz ani token.

Logické meze (`expires_at`) se vždy porovnávají s hodinami relay; TTL Redisu je
jen úklid (mez + 1 h rezerva), nikdy jediná kontrola platnosti.

| Klíč | Typ | Obsah | Životnost |
|---|---|---|---|
| `realm:<realm>` | hash | `slots_total`, `locked` (0/1). Při startu se doplní z konfigurace (`HSETNX`), změny dělá konzole. | trvale |
| `realm:<realm>:accounts` | set | `user_id` účtů, které obsadily slot. Počet = obsazené sloty. | trvale |
| `user:<user_id>` | hash | `realm`, `email`, `state` (`pending` → `creating` → `active`), `created_at`, `totp_secret` (AES-256-GCM, AAD = `user_id`), `user_public_key`. | trvale |
| `email:<realm>:<e-mail>` | string | `user_id` aktivního účtu. | trvale |
| `account_list:<user_id>` | hash | `signed_device_list` (podepsaný seznam bajt po bajtu, jak ho poslalo zařízení), `version`, `list_hash`, `devices` (JSON: id, jméno, třída – výtah z `describe_device_list` jádra, jen pro rozesílání). Uložení porovná drženou verzi a zapíše atomicky (`WATCH`/`MULTI`). | trvale |
| `device:<device_id>` | hash | `user_id`, `realm` (příslušnost podle seznamu), `device_info` (JSON z posledního `hello`). | trvale |
| `device_addresses:<device_id>` | list | posledních 5 adres `{"address","seen_at"}` (jen údaj, neověřeno). | trvale |
| `registration:<registration_id>` | hash | `registration_id`, `state` (`waiting_email` → `waiting_code` → `waiting_account_init`), `realm`, `email`, `device_id`, `device_name`, `device_class`, `client_address`, `registration_code`, `page_key`, `user_id`, `reset`, `created_at`, `expires_at`. Po založení účtu (`create_account`) se smaže – opakované `account_init` hlídá jádro spojení. | `expires_at` + 1 h |
| `registration_page:<sha256(token)>` | string | `registration_id` – odkaz z e-mailu. | 31 min |
| `registration_email:<realm>:<e-mail>` | string | `registration_id` běžící registrace (nová registrace stejné adresy starou zruší). | 31 min |
| `pairing:<pairing_id>` | hash | `pairing_id`, `state` (`waiting_code` → `waiting_approval` → `approved` / `rejected`), `realm`, `email`, `user_id` (prázdné, když účet neexistuje), `device_id`, `signing_key`, `device_name`, `device_class`, `key_agreement_key`, `key_agreement_signature`, `client_address`, `requested_at`, `expires_at`, `user_public_key`, `replaces_device_id`, `notified` (JSON id počítačů, které dostaly žádost – jim jde `device_add_resolved`, i při vypršení), po rozhodnutí `resolved_by_device_id`, `signed_device_list`, `wrapped_user_key`. Rozhodnutí je atomické (první platí); schválený záznam smaže `hello` nového zařízení s `finished_device_add`. | `expires_at` + 1 h |
| `pending:<device_id>` | string | `registration:<hex>` nebo `device_add:<hex>` – rozpracovaná operace zařízení pro `hello.pending`. | do dokončení / vypršení |
| `deadlines` | zset | člen `registration:<hex>` / `pairing:<hex>` / `invite:<hex>` / `invite_result:<hex>`, skóre = `expires_at`; sweeper každou sekundu vyřídí prošlé. | trvale |
| `session:<session_id>` | hash | `realm`, `user_id`, `caller_device_id`, `target_device_id`, `application`, `caller_address`, `created_at`. | 24 h |
| `leg_token:<sha256(token)>` | string | JSON `{session_id, side (caller/target), expires_at}`; spotřebuje se `GETDEL` (jednorázový). | 30 s + 60 s |
| `presence:<device_id>` | hash | `node`, `connection`, `expires_at` – zařízení je online. Obnovuje se s provozem spojení. | 90 s |
| `limit:<jméno>:<subjekt>:<okno>` | string | čítač pevného okna (`INCR` + `EXPIRE`); subjekt = adresa (IPv6 po /64) nebo `realm:e-mail`. Limity: `compat`, `realms` (adresa), `registration_address`, `registration_email`, `device_add_address`. Přidání zařízení limit na samotný e-mail nemá (cizí by jím zablokoval vlastníka). | délka okna |
| `totp_used:<vlastník>` | zset | použité časové kroky TOTP (anti-replay); vlastník `u_…` nebo `admin:<jméno>`. | 2 min (okno ±1 krok + rezerva) |
| `totp_failures:<rozsah>:<subjekt>` | hash | `count`, `since` – chybné kódy. Rozsahy: `registration`, `account_address`, `pairing`, `account_device`. | 15 min |
| `totp_block:<rozsah>:<subjekt>` | string | čas konce bloku (3 chybné kódy → 15 min). | 15 min |
| `admin:<jméno>` | hash | `totp_secret` (AES-256-GCM, AAD = `admin:<jméno>`), `created_at`. | trvale |
| `admin_throttle:<jméno>:<adresa>` | hash | `failures`, `level`, `until`, `last` – zámek konzole se zdvojnásobuje (60 s … 1 den). | 2 dny |
| `traffic:<realm>:<user_id>:<den>` | string | bajty přelité datovými nohami účtu za den (UTC), oba směry dohromady; po směrech (`bytes_to_target`, `bytes_to_caller`) jsou v auditu `session_close`. | 31 dní |
| `audit:<realm>:<RRRR-MM-DD>` | stream | auditní řádky (`line`) realmu za den UTC. | retence + 1 den (30 + 1) |
| `log:<uzel>` | stream | provozní log uzlu (`line`), omezený na `log.stream_lines` řádků. | omezená délka |
| `invite:<handle>` | hash | `handle` (8 B), `realm`, `creator_user_id`, `creator_device_id`, `box_a` (jen ve stavu `live`, pak smazán), `expires_at`, `state` (`live` \| `pending` \| `done` \| `rejected` \| `expired`), `acceptor_user_id`, `accepted_at`, `result_expires_at`. `box_b` se nikdy neukládá. | `expires_at` / `result_expires_at` + 1 h |
| `invite_live:<realm>:<user_id>` | string | hex úchyt jediné živé pozvánky účtu (vytvoření nové starou zruší). | `expires_at` + 1 h |
| `contact_edges:<realm>:<user_id>` | set | symetrická množina `peer_user_id` aktivních kontaktů (strop `contacts.max_edges`, výchozí 512). | trvale (do `contact_remove` / resetu) |
| `contact_cutoff:<realm>:<user_id>` | set | symetrická množina `peer_user_id` po `contact_remove` – brání obejití odebrání přes starou či cizí skupinu až do dokončení nové oboustranné pozvánky. | trvale (do nové pozvánky / resetu) |
| `group_edges:<realm>:<group_id>` | hash | `admin_user_id`, `members` (JSON seznam `user_id`, max 32), `updated_at` – čistě směrovací brána pro `chat` bez názvu a obsahu skupiny. | trvale |
| `user_groups:<realm>:<user_id>` | set | hex `group_id` skupin, jichž je účet členem (max 128 na účet; rychlý průnik `SINTER` při `connect`). | trvale |
| `push_token:<realm>:<device_id>` | hash | `platform` (`apns` \| `apns_voip` \| `fcm`), `token`, `updated_at`. | trvale (do odhlášení) |
| `push_cooldown:<realm>:<device_id>:<urgency>` | string | čas konce coalescing okna (`normal`: 10 s, `call`: 30 s) proti záplavě wake-up pingů. | délka okna + 60 s |

## Uživatelé Redisu (ACL)

`deploy/redis-entrypoint.sh` zapíše při startu do tmpfs:

* `default` vypnutý,
* `ap-relay` – heslo z `AP_RELAY_REDIS_PASSWORD`, všechny klíče, `+@all -@admin -@dangerous`,
* `healthcheck` – jen `PING` (kontrola zdraví kontejneru).
