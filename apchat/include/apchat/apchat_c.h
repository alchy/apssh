// @component apchat
// @purpose   Ploche C API aplikace apchat (sdilena knihovna `apchat`): sluzba chatu nad ap_device, konverzace podle uctu, ramce bez site.
// @depends   ap_c
// @thread    any
//
// Sdilena knihovna `apchat` obsahuje cele C API protokolu (ap_*, hlavicka ithaca/ap/ap_c.h; vzdaleny
// pristup jen jako AP_UNSUPPORTED) a funkce apchat_*. Chyby, buffery a ap_last_error plati stejne.
// Balicek Pythonu apchat (python/apchat) cte casti mezi APCHAT-CDEF-BEGIN a APCHAT-CDEF-END.
#ifndef APCHAT_C_H
#define APCHAT_C_H

#include <ithaca/ap/ap_c.h>

#if defined(APCHAT_STATIC)
#  define APCHAT_API
#elif defined(_WIN32)
#  if defined(APCHAT_BUILDING_SHARED)
#    define APCHAT_API __declspec(dllexport)
#  else
#    define APCHAT_API __declspec(dllimport)
#  endif
#else
#  define APCHAT_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* APCHAT-CDEF-BEGIN */

// Verze rozhrani: hlavni * 10000 + mensi * 100 + oprava; hlavni roste pri zmene, ktera rozbije
// stavajici volani, mensi pri pridani. Stavi na ap_c.h verze 1.x (AP_API_VERSION 10000+).
#define APCHAT_API_VERSION 10100

typedef struct apchat_service apchat_service;

APCHAT_API uint32_t apchat_api_version(void);

// ---- Chat (konverzace self = Poznamky a contact = dva ucty) ----
// Sluzba nad ap_device; vlastni vlakna; vysledky frontou (apchat_wait_events). ap_device_free chat nad
// zarizenim nejdriv zavre (dalsi volani vraci AP_IO); objekt chatu je pak stale potreba uvolnit apchat_free.
// apchat_free pocka na volani z jinych vlaken (napr. apchat_wait_events, ktere hned skonci).
// Bajty v JSON jsou hex malymi: conversation_id, origin_device_id, stream, device_id, delivered_to[].
// Zprava v JSON: {"conversation_id","origin_device_id","stream","seq","sent_at_ms","received_at_ms","arrival","text","own"};
// v historii navic "delivered_to":[hex], "recipients":n (u cizich [] a 0), "delivery":""|"waiting"|"saved"|"delivered" (jen vlastni
// zpravy v konverzaci contact) a "held" (drzena po odebrani kontaktu: nedorucena, poslat znovu?). Text zprav knihovna neloguje.

// options_json (smi byt NULL): {"idle_close_ms","poll_ms","connect_timeout_ms","retry_first_ms","retry_max_ms",
// "max_sessions","max_queued_events","store_directory","memory_store","own_name" (jmeno v pozvance, jen navrh),
// "language":"en"|"cs" (jazyk hlasek)}. Slozku nezaklada. Chyby: IO, UNSUPPORTED, INVALID_ARGUMENT,
// BUSY (slozku chatu uz ma otevrenou jina sluzba).
APCHAT_API int32_t apchat_open(ap_device* device, const uint8_t* options_json, size_t options_size, apchat_service** out_chat);
// Zavre a uvolni; NULL nic nedela.
APCHAT_API void    apchat_free(apchat_service* chat);
APCHAT_API int32_t apchat_start(apchat_service* chat);
APCHAT_API int32_t apchat_close(apchat_service* chat);
// {"enabled","store_open","visibility":"hidden"|"devices"|"contacts","state":"available"|"away"|"busy","note","changed_at"}
APCHAT_API int32_t apchat_settings(const apchat_service* chat, ap_buffer* out_json);
// enabled 1: zalozi slozku chatu v profilu (chyba IO); 0: relacim posle bye disabled.
APCHAT_API int32_t apchat_set_enabled(apchat_service* chat, int32_t enabled);
// "hidden" | "devices" | "contacts" (i kontakty vidi pritomnost a "pise"). Chyba INVALID_ARGUMENT: chat nebyl nikdy zapnut.
APCHAT_API int32_t apchat_set_visibility(apchat_service* chat, const char* visibility);
// state "available" | "away" | "busy"; note NULL = "" (UTF-8 bez ridicich znaku, nejvys 128 B).
APCHAT_API int32_t apchat_set_presence(apchat_service* chat, const char* state, const char* note);
// Prichozi relace z udalosti zarizeni "incoming_session" s "application":"chat". Chyby: IO (nespustena; odmitnuto),
// BUSY (moc relaci; odmitnuto), NOT_FOUND (vyprsela).
APCHAT_API int32_t apchat_accept(apchat_service* chat, const uint8_t* session_id, size_t size);
APCHAT_API int32_t apchat_wake(apchat_service* chat);
// Rozhodne o udalosti zarizeni (JSON jednoho prvku z ap_device_wait_events). *out_handled = 1, kdyz ji spotrebovala.
APCHAT_API int32_t apchat_handle_device_event(apchat_service* chat, const uint8_t* event_json, size_t size, int32_t* out_handled);
// [{"conversation_id","kind":"self"|"contact","peer_user_id" ("" u self),"title","archived","message_count","unread", a kdyz je: "last":zprava}]
APCHAT_API int32_t apchat_conversations(const apchat_service* chat, ap_buffer* out_json);
// query_json (smi byt NULL): {"limit": 1..500 (vychozi 50), "before": {"sent_at_ms","origin_device_id","stream","seq"}} (before nepovinne)
APCHAT_API int32_t apchat_history(const apchat_service* chat, const uint8_t* conversation_id, size_t size,
                                     const uint8_t* query_json, size_t query_size, ap_buffer* out_json);
// out_json = ulozena zprava ("own": true). Chyby: INVALID_ARGUMENT, NOT_FOUND, BUSY ("quota"), IO (neulozena).
APCHAT_API int32_t apchat_send(apchat_service* chat, const uint8_t* conversation_id, size_t size, const char* text,
                                  ap_buffer* out_json);
APCHAT_API int32_t apchat_mark_read(apchat_service* chat, const uint8_t* conversation_id, size_t size);
// Smaze mistni kopii konverzace (uvolni misto); relace zacnou znovu a zpravy autoru z aktualniho seznamu se
// znovu stahnou. Chyby: NOT_FOUND, IO, INVALID_ARGUMENT.
APCHAT_API int32_t apchat_delete_conversation(apchat_service* chat, const uint8_t* conversation_id, size_t size);
APCHAT_API int32_t apchat_set_typing(apchat_service* chat, const uint8_t* conversation_id, size_t size, int32_t active);
// Zarizeni apchat meho uctu (role client): [{"device_id","user_id","name","status_known","online","live","path","state":"unknown"|"available"|"away"|"busy","note","changed_at","pending"}]
APCHAT_API int32_t apchat_peers(const apchat_service* chat, ap_buffer* out_json);
// Pole udalosti: {"event":"message_added", ...zprava} / {"event":"message_delivered","conversation_id","device_id","stream","through_seq"}
// / {"event":"presence_changed","device_id"} / {"event":"typing_changed","conversation_id","device_id","active"}
// / {"event":"peer_link_changed","device_id","live","path"} / {"event":"conversation_changed","conversation_id"}
// / {"event":"storage_failed","what","detail"} / {"event":"events_dropped","count"}
// / {"event":"contact_changed","user_fp"} / {"event":"pairing_changed","inviter"} / {"event":"pairing_message","code","inviter","en","cs"}
// / {"event":"replacement_changed"}.
// Po close a prazdne fronte: AP_IO.
APCHAT_API int32_t apchat_wait_events(apchat_service* chat, int32_t timeout_ms, ap_buffer* out_json);

// Bez site a vlaken. kind "self": user_id, other_user_id NULL; kind "contact": otisky uzivatelskych klicu obou uctu (64 hex malymi,
// ruzne; poradi nehraje roli). Chyba: INVALID_ARGUMENT.
APCHAT_API int32_t apchat_conversation_id(const char* kind, const char* user_id, const char* other_user_id, ap_buffer* out_id);
// Ramec v JSON (stejne klice jako CBOR, bajty hex) <-> telo (CBOR bez delky). Chyby: INVALID_ARGUMENT (encode), FORMAT (decode; text = duvod).
APCHAT_API int32_t apchat_frame_encode(const uint8_t* frame_json, size_t frame_size, ap_buffer* out_body);
APCHAT_API int32_t apchat_frame_decode(const uint8_t* body, size_t size, ap_buffer* out_json);

// ---- Kontakty (docs/contacts.md) ----
// Strana A. apchat_invitation: {"phase":"idle|creating|qr_shown|request_pending|approving|done|ended","code_text" (51 znaku ve skupinach),
// "expires_in","suggested_name" (jmeno, ktere o sobe napsal B; jen navrh),"security_code" (16 skupin po 4 hex),"key_change",
// "approve_expires_in","can_approve","peer_user_fp","message": kod hlasky nebo null}. Zalozeni QR: apchat_invitation_create (jedine zive;
// predchozi se zrusi). Zavreni dialogu: apchat_invitation_close (invite_cancel / odmitnuti). Schvaleni vyzaduje neprazdny alias a
// codes_match = 1 (jinak INVALID_ARGUMENT), pri zmene klice i confirm_key_change = 1. Chyby: INVALID_ARGUMENT, BUSY (zadost ceka /
// kontakty zamcene vymenou zarizeni), NOT_FOUND (zadna zadost), TIMEOUT (lhuta schvaleni vyprsela).
APCHAT_API int32_t apchat_invitation(const apchat_service* chat, ap_buffer* out_json);
APCHAT_API int32_t apchat_invitation_create(apchat_service* chat);
APCHAT_API int32_t apchat_invitation_close(apchat_service* chat);
APCHAT_API int32_t apchat_invitation_approve(apchat_service* chat, const char* alias, int32_t codes_match, int32_t confirm_key_change);
APCHAT_API int32_t apchat_invitation_reject(apchat_service* chat);
// Strana B. apchat_invitee: {"phase":"idle|fetching|awaiting_confirm|accepting|waiting_approval|waiting_contact|done|ended",
// "suggested_name","security_code","key_change","expires_in","peer_user_fp","message"}. apchat_invite_enter: kod z QR / vlozeny
// (preklep: INVALID_ARGUMENT, hlaska code_typo); apchat_invite_confirm: alias B povinny.
APCHAT_API int32_t apchat_invitee(const apchat_service* chat, ap_buffer* out_json);
APCHAT_API int32_t apchat_invite_enter(apchat_service* chat, const char* code);
APCHAT_API int32_t apchat_invite_confirm(apchat_service* chat, const char* alias, int32_t confirm_key_change);
APCHAT_API int32_t apchat_invite_cancel(apchat_service* chat);
// Kontakty: [{"user_fp","user_id","alias","suggested_name","state":"pending_out|pending_in|active|key_changed|removed|blocked","verified",
// "security_code","live","blocked","undelivered","held","devices","conversation_id": hex nebo null}]. user_fp = 64 hex malymi.
APCHAT_API int32_t apchat_contacts(const apchat_service* chat, ap_buffer* out_json);
APCHAT_API int32_t apchat_contact_remove(apchat_service* chat, const char* user_fp);
APCHAT_API int32_t apchat_contact_block(apchat_service* chat, const char* user_fp);
APCHAT_API int32_t apchat_contact_unblock(apchat_service* chat, const char* user_fp);
APCHAT_API int32_t apchat_contact_set_alias(apchat_service* chat, const char* user_fp, const char* alias);
// Odesle zpravy drzene po odebrani kontaktu; samy se neposilaji. INVALID_ARGUMENT: kontakt neni aktivni.
APCHAT_API int32_t apchat_contact_resend(apchat_service* chat, const char* user_fp);
// Mistni smazani Poznamek; INVALID_ARGUMENT, kdyz ucet ma dalsi zarizeni (poslala by je zpet).
APCHAT_API int32_t apchat_wipe_notes(apchat_service* chat);
// Nahrada zarizeni: {"state":"none|pending_here|pending_other|expired","expires_in","replacement": hex|null,"originals":[hex],"contacts_locked"}.
// apchat_replacement_finish: vyradi puvodni zarizeni (NULL / 0 = jedine mozne). Samo se vyradi vyprsele nahrazujici zarizeni.
APCHAT_API int32_t apchat_replacement(const apchat_service* chat, ap_buffer* out_json);
APCHAT_API int32_t apchat_replacement_finish(apchat_service* chat, const uint8_t* original_device_id, size_t size);
// Katalog hlasek z tabulky 3.4: [{"code","en","cs"}]. Bez sluzby.
APCHAT_API int32_t apchat_message_catalog(ap_buffer* out_json);

/* APCHAT-CDEF-END */

#ifdef __cplusplus
}
#endif

#endif  // APCHAT_C_H
