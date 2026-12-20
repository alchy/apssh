// @component apchat_c_v2
// @purpose   Stabilni ploche C ABI v2 (APCHAT_V2_API_VERSION 20000) nad Single-Actor ChatServiceV2 a IthacaTransportAdapter pro iOS (Swift), Android (JNI), macOS, Linux, Windows a Python.
// @depends   ap_c
// @thread    any
//
// Pravidla:
//   - Vsechny funkce vraceji `int` (AP_OK = 0, AP_INVALID_ARGUMENT = 1, ...). Zadne vyjimky pres ABI.
//   - (NULL, size > 0) vzdy vraci AP_INVALID_ARGUMENT.
//   - Vystupni `ap_buffer` se uvolnuje pres `apchat_v2_buffer_free` (nuluje pamet pres crypto::secureZero).
//   - TOTP enklava (totp_c.h) je 100 % fyzicky oddelena a NENI soucasti teto knihovny!
#ifndef APCHAT_V2_APCHAT_C_V2_H
#define APCHAT_V2_APCHAT_C_V2_H

#include <ithaca/ap/ap_c.h>

#include <stddef.h>
#include <stdint.h>

#if defined(APCHAT_V2_STATIC)
#  define APCHAT_V2_API
#elif defined(_WIN32)
#  if defined(APCHAT_V2_BUILDING_SHARED)
#    define APCHAT_V2_API __declspec(dllexport)
#  else
#    define APCHAT_V2_API __declspec(dllimport)
#  endif
#else
#  define APCHAT_V2_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define APCHAT_V2_API_VERSION     20000
#define APCHAT_V2_ERR_UNSUPPORTED AP_UNSUPPORTED

/* APCHAT-V2-CDEF-BEGIN */

typedef struct apchat_v2_service     apchat_v2_service;
typedef struct apchat_v2_blob_reader apchat_v2_blob_reader;

// Verze C ABI v2 (20000).
APCHAT_V2_API uint32_t apchat_v2_api_version(void);

// Uvolni pamet vystupniho `ap_buffer` a bezpecne ji vynuluje pres crypto::secureZero.
APCHAT_V2_API void apchat_v2_buffer_free(ap_buffer* buffer);

// Text posledni chyby (UTF-8, sanitizovany bez cest k souborum). Uvolnuje apchat_v2_buffer_free.
APCHAT_V2_API int apchat_v2_last_error(ap_buffer* out_text);

// Strukturovana posledni chyba jako sanitizovany JSON:
// {"code":"...","category":"network|auth|mitm|totp_lockout|keystore|storage|protocol|internal",
//  "relay_error":"...","retry_after_sec":0}
// Uvolnuje apchat_v2_buffer_free.
APCHAT_V2_API int apchat_v2_last_error_json(ap_buffer* out_json);

// Prisny prevod podpisu ECDSA-P256 z ASN.1 DER na kanonicky 64B surovy podpis r || s (Low-S).
// Uvolnuje apchat_v2_buffer_free.
APCHAT_V2_API int apchat_v2_p256_der_to_raw64(const uint8_t* der_sig, size_t der_size,
                                              ap_buffer* out_raw64);

// ---- Zivotni cyklus sluzby ----

// Otevre Single-Actor sluzbu podle JSON konfigurace:
// {"store_dir":"...", "master_key_hex":"<64 hex>", "profile_dir":"<nepovinne>",
//  "primary_relay":"<nepovinne>", "device_keys_hex":"<128 hex, nepovinne>",
//  "self_user_fp_hex":"<64 hex, nepovinne>", "big_blob_rate_bytes_per_sec":..., "big_blob_burst_bytes":...}
APCHAT_V2_API int  apchat_v2_open(const char* config_json, size_t config_size, apchat_v2_service** out);

// Otevre Single-Actor sluzbu nad externim/hardwarovym ulozistem klicu (Secure Enclave, Keystore, TPM).
// Pokud `hw_keys == NULL`, chova se stejne jako `apchat_v2_open`.
// `hw_keys->destroy(hw_keys->user_data)` se zavola VYHRADNE pri zaniku uspesne otevrene sluzby
// (NIKDY pri selhani `apchat_v2_open_with_keys`!).
APCHAT_V2_API int  apchat_v2_open_with_keys(const char* config_json, size_t config_size,
                                            const ap_device_keys_callbacks* hw_keys,
                                            apchat_v2_service** out);

APCHAT_V2_API void apchat_v2_free(apchat_v2_service* svc);
APCHAT_V2_API int  apchat_v2_start(apchat_v2_service* svc);
APCHAT_V2_API int  apchat_v2_close(apchat_v2_service* svc);
// Bezpecny wipe zarizeni: odpoji transport, smaze HW klice a profil, emituje push_unregister, crypto-shred DB a blobu.
APCHAT_V2_API int  apchat_v2_wipe_device(apchat_v2_service* svc);

// ---- Bez-deadlockovy udalostni model (nulovy polling) ----

// Registruje wake callback volany VZDY mimo interni zamky pri nove udalosti. cb == NULL callback zrusi.
APCHAT_V2_API int apchat_v2_set_wake_callback(apchat_v2_service* svc, void (*cb)(void*), void* ctx);
// Neblokujici vybrani vsech cekajicich udalosti (JSON pole).
APCHAT_V2_API int apchat_v2_drain_events(apchat_v2_service* svc, ap_buffer* out_json);
// Blokujici cekani na udalosti (timeout_ms < 0: bez limitu, 0: neblokujici, > 0: max ms).
APCHAT_V2_API int apchat_v2_wait_events(apchat_v2_service* svc, int timeout_ms, ap_buffer* out_json);

// ---- Mobilni zivotni cyklus ----

APCHAT_V2_API int apchat_v2_on_foreground(apchat_v2_service* svc);
APCHAT_V2_API int apchat_v2_on_background(apchat_v2_service* svc);
APCHAT_V2_API int apchat_v2_on_network_changed(apchat_v2_service* svc);
APCHAT_V2_API int apchat_v2_on_push_wake(apchat_v2_service* svc, uint32_t budget_ms);

// ---- Snapshoty a Domenove intenty ----

// kind: "conversations" | "history" | "contacts" | "custom_attr_defs" | "scratchpads"
//     | "scratchpad_revisions" | "groups" | "blob_progress" | "reminders" | "call_state"
//     | "app_settings" | "self" | "gateway" | "devices"
// params_json smi byt NULL pouze pokud params_size == 0.
APCHAT_V2_API int apchat_v2_snapshot(apchat_v2_service* svc, const char* kind,
                                     const char* params_json, size_t params_size, ap_buffer* out_json);

// action: "send_text" | "mark_read" | "set_conversation_muted" | "save_app_settings" | "set_presence"
//       | "upsert_contact" | "set_contact_visibility" | "block_contact" | "delete_contact"
//       | "contact_remove" | "define_custom_attr" | "set_contact_custom_attr" | "scratchpad_commit"
//       | "create_group" | "reminder_offer" | "reminder_accept" | "reminder_decline" | "reminder_ack"
//       | "reminder_snooze" | "reminder_cancel" | "reminder_tick" | "invite_create" | "invite_verify"
//       | "invite_fetch" | "invite_accept" | "invite_done" | "invite_cancel" | "invite_reject"
//       | "call_start" | "call_accept" | "call_mode" | "call_hangup" | "wipe_device"
//       | "gateway_connect" | "gateway_disconnect" | "set_relay" | "set_invisible"
//       | "register_account" | "pair_start" | "pair_approve" | "revoke_device"
//       | "export_backup" | "import_backup"
// out_json smi byt NULL, pokud volajici nepotrebuje odpoved.
APCHAT_V2_API int apchat_v2_dispatch_intent(apchat_v2_service* svc, const char* action,
                                            const char* params_json, size_t params_size, ap_buffer* out_json);

// ---- Streamovany import a random-access cteni priloh (zero-plaintext na disku) ----

// Cte prilohu streamovane po 48 KiB blocich primo z FD mimo Core Worker vlakno,
// aplikuje MediaGuard (zakaz SVG/HTML, EXIF/XMP/GPS strip, sanitizace nazvu) a odesle obalku.
APCHAT_V2_API int apchat_v2_blob_import_fd(apchat_v2_service* svc, int fd, const char* conv_id_hex,
                                           const char* mime_hint, const char* filename, const char* caption,
                                           ap_buffer* out_json);

// Windows varianta streamovaneho importu primo z Win32 HANDLE (pouziva ReadFile bez CRT fd).
// Na ne-Windows platformach vraci AP_UNSUPPORTED.
APCHAT_V2_API int apchat_v2_blob_import_handle(apchat_v2_service* svc, void* win32_handle,
                                               const char* conv_id_hex, const char* mime_hint,
                                               const char* filename, const char* caption,
                                               ap_buffer* out_json);

APCHAT_V2_API int  apchat_v2_blob_reader_open(apchat_v2_service* svc, const char* blob_id_hex,
                                              apchat_v2_blob_reader** out);
APCHAT_V2_API int  apchat_v2_blob_reader_read_at(apchat_v2_blob_reader* reader, uint64_t offset,
                                                 uint8_t* dst, size_t len, size_t* out_read);
APCHAT_V2_API void apchat_v2_blob_reader_close(apchat_v2_blob_reader* reader);

// ---- Kanonicke URI pozvanek (apchat://invite/v2/<41-znaku>) a overeni bezpecnostniho kodu (C-03, H-12) ----

APCHAT_V2_API int apchat_v2_invite_parse(const char* uri_or_code, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_invite_create(apchat_v2_service* svc, const char* display_name, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_invite_accept(apchat_v2_service* svc, const char* uri_or_code,
                                          const char* box_a_hex, const char* display_name, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_invite_complete(apchat_v2_service* svc, const char* handle_hex,
                                            const char* box_b_hex, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_upsert_contact(apchat_v2_service* svc, const char* contact_json, size_t contact_size);
APCHAT_V2_API int apchat_v2_verify_contact_safety_code(apchat_v2_service* svc, const char* user_fp_hex,
                                                       const char* safety_code);

// ---- Konfigurace brany, registrace uctu a sprava zarizeni (H-16, M-31, M-49) ----

APCHAT_V2_API int apchat_v2_gateway_configure(apchat_v2_service* svc, const char* config_json,
                                              size_t config_size, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_register_account(apchat_v2_service* svc, const char* email, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_device_add(apchat_v2_service* svc, const char* email, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_submit_totp_code(apchat_v2_service* svc, const char* totp_code, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_approve_device_add(apchat_v2_service* svc, const char* pairing_id_hex,
                                               int approve, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_revoke_device(apchat_v2_service* svc, const char* device_id_hex,
                                          ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_list_account_devices(apchat_v2_service* svc, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_status_json(apchat_v2_service* svc, ap_buffer* out_json);

// ---- VoIP hovory odlozeny do v1.1 — vzdy ciste selzou s APCHAT_V2_ERR_UNSUPPORTED (H-05) ----

APCHAT_V2_API int apchat_v2_call_start(apchat_v2_service* svc, const char* params_json,
                                       size_t params_size, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_call_accept(apchat_v2_service* svc, const char* params_json,
                                        size_t params_size, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_call_mode(apchat_v2_service* svc, const char* params_json,
                                      size_t params_size, ap_buffer* out_json);
APCHAT_V2_API int apchat_v2_call_hangup(apchat_v2_service* svc, const char* params_json,
                                        size_t params_size, ap_buffer* out_json);

/* APCHAT-V2-CDEF-END */

#ifdef __cplusplus
}
#endif

#endif  // APCHAT_V2_APCHAT_C_V2_H
