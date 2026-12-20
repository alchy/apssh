// @component apchat_totp_c
// @purpose   Fyzicky oddelene C ABI pro TOTP enklavu (libapchat_totp): 100 % izolovane od chatove sluzby, uloziste i site.
// @depends   ap_c
// @thread    any
//
// BEZPECNOSTNI IZOLACE:
//   - Sdilena knihovna `apchat_totp_shared` (libapchat_totp.dylib / .so / .dll) NIKDY nelinkuje
//     apchat_core, apchat_service_v2, apchat_store_v2 ani zadnou sitovou vrstvu.
//   - Veskerou pamet z `ap_buffer` lze uvolnit pres `apchat_totp_buffer_free` (nuluje pres secureZero).
#ifndef APCHAT_TOTP_TOTP_C_H
#define APCHAT_TOTP_TOTP_C_H

#include <ithaca/ap/ap_c.h>

#include <stddef.h>
#include <stdint.h>

#if defined(APCHAT_TOTP_STATIC)
#  define APCHAT_TOTP_API
#elif defined(_WIN32)
#  if defined(APCHAT_TOTP_BUILDING_SHARED)
#    define APCHAT_TOTP_API __declspec(dllexport)
#  else
#    define APCHAT_TOTP_API __declspec(dllimport)
#  endif
#else
#  define APCHAT_TOTP_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define APCHAT_TOTP_API_VERSION 20000

typedef struct apchat_totp_vault    apchat_totp_vault;
typedef struct apchat_totp_multi_qr apchat_totp_multi_qr;

// Cista C vtable pro vnejsi/HW uloziste klicu a monotonni epochu TOTP trezoru
// (Secure Enclave / Keychain / StrongBox / TPM).
// wrap_key a unwrap_key jsou povinne; read_epoch a write_epoch jsou volitelne (musi byt bud oba NULL,
// nebo oba vyplnene); destroy je volitelny (NULL = bez uvolneni).
// Zivotnost destroy(user_data): pokud apchat_totp_open_with_key_port vrati chybu != AP_OK,
// destroy se NESMI zavolat; pri uspechu se zavola prave jednou v apchat_totp_free.
typedef struct apchat_totp_key_port_callbacks {
    int32_t (*wrap_key)(void* user_data, const uint8_t* plain_key, size_t plain_len,
                        uint8_t* out_wrapped, size_t out_capacity, size_t* out_wrapped_len);
    int32_t (*unwrap_key)(void* user_data, const uint8_t* wrapped_key, size_t wrapped_len,
                          uint8_t* out_plain, size_t out_capacity);
    int32_t (*read_epoch)(void* user_data, uint64_t* out_epoch);
    int32_t (*write_epoch)(void* user_data, uint64_t epoch);
    void* user_data;
    void (*destroy)(void* user_data);
} apchat_totp_key_port_callbacks;

APCHAT_TOTP_API uint32_t apchat_totp_api_version(void);
APCHAT_TOTP_API void     apchat_totp_buffer_free(ap_buffer* buffer);
APCHAT_TOTP_API int      apchat_totp_last_error(ap_buffer* out_text);

// Otevre handle pro TOTP trezor na ceste `vault_path` (s vestavenym PlatformVaultKeyPort nad OS Keychain/DPAPI/Keyring).
// `kdf_iterations == 0` pouzije produkcni vychozi Argon2id parametry;
// nenulove hodnoty mimo [600 000, 2 000 000] okamzite selzou s AP_INVALID_ARGUMENT.
APCHAT_TOTP_API int  apchat_totp_open(const char* vault_path, uint32_t kdf_iterations, apchat_totp_vault** out);
APCHAT_TOTP_API int  apchat_totp_open_with_key_port(const char* vault_path, uint32_t kdf_iterations,
                                                    const apchat_totp_key_port_callbacks* key_port,
                                                    apchat_totp_vault** out);
// Volitelny callback pro kryptografickou skartaci HW klice v apchat_totp_reset_vault (L-23).
APCHAT_TOTP_API int  apchat_totp_set_destroy_key_callback(apchat_totp_vault* vault,
                                                          int32_t (*destroy_key)(void* user_data));
APCHAT_TOTP_API void apchat_totp_free(apchat_totp_vault* vault);

// Zamkne trezor v RAM, vynuluje tajemstvi, znici OS/HW klic a bezpecne prepise a smaze soubor trezoru.
APCHAT_TOTP_API int apchat_totp_reset_vault(apchat_totp_vault* vault);

// Vytvori novy trezor chraneny kombinaci Argon2id(PIN) + OS/HW klice (>= 6 cislic) a ulozi ho na disk.
// Selze, pokud soubor trezoru jiz existuje (vyzaduje explicitni apchat_totp_reset_vault).
APCHAT_TOTP_API int apchat_totp_create_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len);
// Odemkne trezor PINem s vynucenim monotonniho exponencialniho backoffu (cas se vzdy clampuje na monotonni cas enklavy).
APCHAT_TOTP_API int apchat_totp_unlock_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len, uint64_t now_ms);
// Odemkne trezor PINem s casem ctenym primo z monotonniho zdroje uvnitr enklavy.
APCHAT_TOTP_API int apchat_totp_unlock_pin_now(apchat_totp_vault* vault, const char* pin, size_t pin_len);
// Okamzite vynuluje vsechny seedy i master klic v RAM a zamkne trezor.
APCHAT_TOTP_API int apchat_totp_lock(apchat_totp_vault* vault);
// *out_unlocked = 1 pokud odemceno, 0 pokud zamceno.
APCHAT_TOTP_API int apchat_totp_is_unlocked(const apchat_totp_vault* vault, int* out_unlocked);

// Prida polozku z `otpauth://totp/...` URI (s cistou deduplikaci identickych polozek) a atomicky ulozi trezor.
// out_entry_json smi byt NULL; jinak vraci JSON metadat bez tajneho seedu.
APCHAT_TOTP_API int apchat_totp_add_uri(apchat_totp_vault* vault, const char* otpauth_uri, size_t uri_len,
                                        ap_buffer* out_entry_json);
// Odebere polozku dle 32znakovych hex znaku `entry_id_hex` (16 B) a atomicky ulozi trezor.
APCHAT_TOTP_API int apchat_totp_remove_entry(apchat_totp_vault* vault, const char* entry_id_hex);

// Vraci JSON pole aktualnich TOTP kodu pro cas `now_sec` (vyzaduje odemceny trezor):
// [{"id":"<32 hex>","issuer":"...","account":"...","algorithm":"SHA1|SHA256|SHA512",
//   "digits":6,"period":30,"code":"123456","remaining_sec":17}]
APCHAT_TOTP_API int apchat_totp_list_codes(const apchat_totp_vault* vault, uint64_t now_sec, ap_buffer* out_json);
// Totez s casem `now_sec` ctenym primo ze system_clock uvnitr enklavy.
APCHAT_TOTP_API int apchat_totp_list_codes_now(const apchat_totp_vault* vault, ap_buffer* out_json);

// Overi 6 ASCII cislic `code6` v konstantnim case proti aktualnimu oknu system_clock u `entry_id_hex`
// (nebo u jedinne polozky trezoru, pokud entry_id_hex == NULL nebo "") bez exportu jakehokoli seedu,
// s limitem max 5 chybnych pokusu na 30s okno (M-12).
APCHAT_TOTP_API int apchat_totp_verify_current_code(const apchat_totp_vault* vault, const char* entry_id_hex,
                                                    const char* code6, int* out_matched);

// Exportuje vsechny polozky odemceneho trezoru do sifrovaneho binarniho formatu `.aptotp` (Argon2id + AES-256-GCM).
APCHAT_TOTP_API int apchat_totp_export_aptotp(const apchat_totp_vault* vault,
                                              const char* passphrase, size_t passphrase_len,
                                              ap_buffer* out_buf);

// Importuje polozky ze sifrovaneho `.aptotp` do odemceneho trezoru transakcne s deduplikaci a atomickym ulozenim.
// out_json smi byt NULL; jinak vraci {"added": N, "skipped_duplicates": M}.
APCHAT_TOTP_API int apchat_totp_import_aptotp(apchat_totp_vault* vault,
                                              const uint8_t* data, size_t data_len,
                                              const char* passphrase, size_t passphrase_len,
                                              ap_buffer* out_json);

// Exportuje 1..50 uctu odemceneho trezoru do offline multi-QR (Base45) chraneneho Argon2id + 6mistnym PINem.
// Vraci JSON {"transfer_id":"<16 hex>","qr_key_hex":"<64 hex>","frames":["..."]}.
APCHAT_TOTP_API int apchat_totp_export_multi_qr(const apchat_totp_vault* vault,
                                                const char* pin6, size_t pin6_len,
                                                ap_buffer* out_json);

// Jednorazovy atomicky import multi-QR ramcu do odemceneho trezoru (v libovolnem poradi, s deduplikaci).
// `frames` je pole `frame_count` C-retezcu Base45 QR ramcu; `qr_key_hex` je 64 hex znaku (32 B K_qr);
// `pin6` je 6mistny PIN. Desifrovani i zpracovani K_qr + pin6 probiha uvnitr TOTP enklavy bez uniku seedu.
// out_json smi byt NULL; jinak vraci {"added": N, "skipped_duplicates": M}.
APCHAT_TOTP_API int apchat_totp_import_multi_qr(apchat_totp_vault* vault,
                                                const char* const* frames, size_t frame_count,
                                                const char* qr_key_hex,
                                                const char* pin6, size_t pin6_len,
                                                ap_buffer* out_json);

// Inkrementalni skladac multi-QR ramcu (pro postupne skenovani kamerou).
APCHAT_TOTP_API int  apchat_totp_multi_qr_create(apchat_totp_multi_qr** out);
APCHAT_TOTP_API void apchat_totp_multi_qr_destroy(apchat_totp_multi_qr* assembler);
// Prida jeden Base45 QR ramec (overi hlavicku AQ1, transfer_id a CRC-16).
// out_progress_json smi byt NULL; jinak vraci {"received": N, "total": M, "complete": true|false}.
APCHAT_TOTP_API int  apchat_totp_multi_qr_feed(apchat_totp_multi_qr* assembler,
                                               const char* frame, size_t frame_len,
                                               ap_buffer* out_progress_json);
// Po prijeti vsech ramcu overi AEAD pomoci `qr_key_hex` (64 hex znaku) + `pin6`,
// slouci ucty do odemceneho trezoru transakcne s deduplikaci a atomicky trezor ulozi.
// out_json smi byt NULL; jinak vraci {"added": N, "skipped_duplicates": M}.
APCHAT_TOTP_API int  apchat_totp_multi_qr_finalize_import(apchat_totp_multi_qr* assembler,
                                                          apchat_totp_vault* vault,
                                                          const char* qr_key_hex,
                                                          const char* pin6, size_t pin6_len,
                                                          ap_buffer* out_json);

// Generuje kryptograficky bezpecnou prenosovou/zalozni frazi (CSPRNG, 120 bitu entropie,
// 24 znaku Crockford Base32 po 4 znacich oddelenych pomlckou).
// Vystupni buffer je nutne uvolnit pres `apchat_totp_buffer_free` (nuluje pamet).
APCHAT_TOTP_API int apchat_totp_generate_passphrase(ap_buffer* out_passphrase);

// Exportuje jednu polozku odemceneho trezoru dle 32znakovych hex znaku `entry_id_hex`
// jako standardni `otpauth://totp/...` URI (s URL-enkodovanim). Vyzaduje odemceny trezor!
// Vystupni buffer obsahuje citlivy secret a musi byt uvolnen pres `apchat_totp_buffer_free`.
APCHAT_TOTP_API int apchat_totp_export_entry_uri(const apchat_totp_vault* vault,
                                                 const char* entry_id_hex,
                                                 ap_buffer* out_uri);

// Vraci aktualni stav exponencialniho backoffu trezoru:
// {"failed_attempts": N, "lockout_until_ms": M}
APCHAT_TOTP_API int apchat_totp_backoff_status(const apchat_totp_vault* vault, ap_buffer* out_json);

#ifdef __cplusplus
}
#endif

#endif  // APCHAT_TOTP_TOTP_C_H
