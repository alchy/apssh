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

typedef struct apchat_totp_vault apchat_totp_vault;

APCHAT_TOTP_API uint32_t apchat_totp_api_version(void);
APCHAT_TOTP_API void     apchat_totp_buffer_free(ap_buffer* buffer);
APCHAT_TOTP_API int      apchat_totp_last_error(ap_buffer* out_text);

// Otevre handle pro TOTP trezor na ceste `vault_path`.
// `kdf_iterations == 0` pouzije produkcni vychozi hodnotu OWASP (600 000 PBKDF2-HMAC-SHA256).
APCHAT_TOTP_API int  apchat_totp_open(const char* vault_path, uint32_t kdf_iterations, apchat_totp_vault** out);
APCHAT_TOTP_API void apchat_totp_free(apchat_totp_vault* vault);

// Vytvori novy trezor chraneny PINem (>= 6 cislic) a ulozi ho na disk.
APCHAT_TOTP_API int apchat_totp_create_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len);
// Odemkne trezor PINem s vynucenim exponencialniho backoffu.
APCHAT_TOTP_API int apchat_totp_unlock_pin(apchat_totp_vault* vault, const char* pin, size_t pin_len, uint64_t now_ms);
// Okamzite vynuluje vsechny seedy i master klic v RAM a zamkne trezor.
APCHAT_TOTP_API int apchat_totp_lock(apchat_totp_vault* vault);
// *out_unlocked = 1 pokud odemceno, 0 pokud zamceno.
APCHAT_TOTP_API int apchat_totp_is_unlocked(const apchat_totp_vault* vault, int* out_unlocked);

// Prida polozku z `otpauth://totp/...` URI a atomicky ulozi trezor.
// out_entry_json smi byt NULL; jinak vraci JSON metadat bez tajneho seedu.
APCHAT_TOTP_API int apchat_totp_add_uri(apchat_totp_vault* vault, const char* otpauth_uri, size_t uri_len,
                                        ap_buffer* out_entry_json);
// Odebere polozku dle 32znakovych hex znaku `entry_id_hex` (16 B) a atomicky ulozi trezor.
APCHAT_TOTP_API int apchat_totp_remove_entry(apchat_totp_vault* vault, const char* entry_id_hex);

// Vraci JSON pole aktualnich TOTP kodu pro cas `now_sec` (vyzaduje odemceny trezor):
// [{"id":"<32 hex>","issuer":"...","account":"...","algorithm":"sha1|sha256|sha512",
//   "digits":6,"period":30,"code":"123456","remaining_sec":17}]
APCHAT_TOTP_API int apchat_totp_list_codes(const apchat_totp_vault* vault, uint64_t now_sec, ap_buffer* out_json);

// Exportuje vsechny polozky odemceneho trezoru do sifrovaneho binarniho formatu `.aptotp` (Argon2id + AES-256-GCM).
APCHAT_TOTP_API int apchat_totp_export_aptotp(const apchat_totp_vault* vault,
                                              const char* passphrase, size_t passphrase_len,
                                              ap_buffer* out_buf);

// Importuje polozky ze sifrovaneho `.aptotp` do odemceneho trezoru s deduplikaci a atomickym ulozenim.
// out_json smi byt NULL; jinak vraci {"added": N, "skipped_duplicates": M}.
APCHAT_TOTP_API int apchat_totp_import_aptotp(apchat_totp_vault* vault,
                                              const uint8_t* data, size_t data_len,
                                              const char* passphrase, size_t passphrase_len,
                                              ap_buffer* out_json);

// Exportuje 1..50 uctu odemceneho trezoru do offline multi-QR (Base45) chraneneho 6mistnym PINem.
// Vraci JSON {"transfer_id":"<16 hex>","qr_key_hex":"<64 hex>","frames":["..."]}.
APCHAT_TOTP_API int apchat_totp_export_multi_qr(const apchat_totp_vault* vault,
                                                const char* pin6, size_t pin6_len,
                                                ap_buffer* out_json);

// Vraci aktualni stav exponencialniho backoffu trezoru:
// {"failed_attempts": N, "lockout_until_ms": M}
APCHAT_TOTP_API int apchat_totp_backoff_status(const apchat_totp_vault* vault, ap_buffer* out_json);

#ifdef __cplusplus
}
#endif

#endif  // APCHAT_TOTP_TOTP_C_H
