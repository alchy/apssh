// @component apssh_c
// @purpose   C API vzdaleneho pristupu aplikace apssh (apssh_access_*, apssh_device_exec, apssh_device_end_access): rozsireni plocheho C API knihovny ve sdilene knihovne `apssh` aplikace.
// @depends   -
// @thread    any
//
// Funkce jsou ve sdilene knihovne aplikace apssh (cil apssh_shared v apssh/CMakeLists.txt) spolu s celym
// C API protokolu z knihovny (include/ithaca/apssh/apssh_c.h v ithaca-lib); sdilena knihovna `apssh`
// samotne knihovny ithaca-lib (relay) je nema. Plati pravidla rozhrani z apssh_c.h: kody chyb APSSH_*,
// text chyby apssh_last_error(), pamet apssh_buffer (apssh_buffer_free), objekty zarizeni apssh_device.
// Funkce teto casti maji sit a vlakna jako fasada (apssh_device_*): kazde spojeni obsluhuje vlastni
// vlakno uvnitr knihovny a funkce jednoho objektu smi volat vice vlaken.
//
// Balicek Pythonu apssh_app (apssh/python/apssh_app) cte deklarace mezi znackami
// APSSH-ACCESS-CDEF-BEGIN a APSSH-ACCESS-CDEF-END; plati pro ne stejna omezeni jako v apssh_c.h
// (podmnozina C, kterou umi cffi: zadna podminena kompilace, zadna makra s parametry).
#ifndef APSSH_APSSH_ACCESS_C_H
#define APSSH_APSSH_ACCESS_C_H

#include <ithaca/apssh/apssh_c.h>

#ifdef __cplusplus
extern "C" {
#endif

/* APSSH-ACCESS-CDEF-BEGIN */

typedef struct apssh_access_service apssh_access_service;

// ---- Vzdaleny pristup: SSH uvnitr relace mezi zarizenimi (od verze 1.4.0) ----
//
// Prikaz na jinem zarizeni uctu. Uvnitr relace aplikace "apssh" bezi SSH: cil se prokaze klicem
// hostitele, ktery poslal overenou relaci (zadne "duverovat pri prvnim pouziti"), volajici heslem
// uctu operacniho systemu, pod kterym na cili apssh bezi. Heslo cil chce jen poprve; pak ma volajici
// ZARIZENI povoleni (jen v pameti cile, do odvolani nebo konce sluzby). Tri spatna hesla = blokace
// dvojice zarizeni x ucet na 15 minut. Heslo jde vyhradne parametrem `password` (nikdy v JSON),
// knihovna ho neuklada ani neloguje.
// Knihovna sestavena bez SSH (volba APSSH_WITH_SSH=OFF v apssh/CMakeLists.txt): apssh_access_available()
// vraci 0 a ostatni funkce teto casti APSSH_UNSUPPORTED.

// 1 = knihovna umi vzdaleny pristup (je sestavena s SSH), 0 = neumi.
APSSH_API int32_t apssh_access_available(void);

// Cil: sluzba, ktera prijima relace vzdaleneho pristupu. Klic hostitele (apssh.ssh_host_key) a
// pocitadla spatnych hesel (apssh.ssh_attempts.json) drzi v profilu zarizeni; `device` musi sluzbu prezit.
// options_json (smi byt NULL): {"allow_exec": bool (vychozi FALSE - vzdalene prikazy zakazane),
// "failure_delay_ms": zdrzeni po spatnem hesle (1000), "max_failures" (3), "block_seconds" (900),
// "max_connections" (16)}. Heslo overuje operacni system (Windows LogonUser, jinde PAM).
// Chyby: IO, FORMAT (poskozeny klic hostitele), INTERNAL, UNSUPPORTED.
APSSH_API int32_t apssh_access_service_open(apssh_device* device, const uint8_t* options_json, size_t options_size,
                                            apssh_access_service** out_service);
// JEN PRO TESTY: jako apssh_access_service_open, ale heslo NEOVERUJE operacni system - prijme se
// presne `test_password` (aspon 8 bajtu). Sluzba o sobe hlasi "verifier_test_only": true. Program
// apssh ani zadna aplikace tuto funkci nevola; existuje, aby testy nikdy nepotrebovaly skutecne heslo.
APSSH_API int32_t apssh_access_service_open_for_tests(apssh_device* device, const uint8_t* options_json, size_t options_size,
                                                      const uint8_t* test_password, size_t test_password_size,
                                                      apssh_access_service** out_service);
// Zavre bezici relace vzdaleneho pristupu, pocka na jejich vlakna a uvolni objekt. Volat pred apssh_device_free.
APSSH_API void apssh_access_service_free(apssh_access_service* service);
// {"account","host_key_fingerprint","allow_exec","verifier":windows_logon|pam|none|test,
// "verifier_available","verifier_test_only","connections"}.
APSSH_API int32_t apssh_access_service_info(const apssh_access_service* service, apssh_buffer* out_json);
// Povoli (1) / zakaze (0) vzdalene prikazy pro dalsi relace.
APSSH_API int32_t apssh_access_service_set_allow_exec(apssh_access_service* service, int32_t allow);
// Prijme prichozi relaci z udalosti "incoming_session" s "application":"apssh" (session_id 16 B) a
// obslouzi ji ve vlastnim vlakne sluzby. Chyby: NOT_FOUND (relace uz neceka), INVALID_ARGUMENT
// (jina aplikace), BUSY (prilis mnoho relaci), IO.
APSSH_API int32_t apssh_access_service_accept(apssh_access_service* service, const uint8_t* session_id, size_t size);
// Zarizeni s povolenim: [{"device_id","granted_at_ms"}].
APSSH_API int32_t apssh_access_service_grants(const apssh_access_service* service, apssh_buffer* out_json);
// Odvola povoleni zarizeni (device_id 32 B) a zavre jeho bezici relace. Chyba: NOT_FOUND (povoleni nema).
APSSH_API int32_t apssh_access_service_revoke(apssh_access_service* service, const uint8_t* device_id, size_t size);
// Odvola vsechna povoleni; out_count (smi byt NULL) = kolik jich bylo.
APSSH_API int32_t apssh_access_service_revoke_all(apssh_access_service* service, int32_t* out_count);

// Volajici: jeden prikaz na zarizeni uctu (device_id 32 B). Blokuje do konce prikazu.
// request_json: {"command": text pro shell cile (povinne), "timeout_ms": mez na prikaz (0 = bez meze),
// "connect_timeout_ms": otevreni relace a kroky SSH (30000), "max_output_bytes": mez vystupu
// (stdout a stderr dohromady; vychozi 16777216, 0 = bez meze) - co se nevejde, se zahodi}.
// input (smi byt NULL): bajty na vstup prikazu. password (smi byt NULL = heslo neni k dispozici):
// heslo uctu na cili v UTF-8; pouzije se jen kdyz ho cil chce, a jen jednou.
// out_result_json: {"exit_status": cislo nebo null (cil kod neposlal),"exit_signal","used_password",
// "host_key_fingerprint","output_truncated": vystup presahl mez a byl zkracen};
// out_stdout / out_stderr: vystup prikazu (bajty).
// Chyby (text apssh_last_error konci uvedenym slovem): UNSUPPORTED "policy_denied" (cil vzdalene
// prikazy nepovoluje) / "verifier_unavailable" (cil heslo neumi overit), VERIFICATION_FAILED
// "password_required" (cil chce heslo a zadne nebylo predano) / "bad_password" / "host_key_mismatch",
// BUSY "blocked:<sekund>" (prilis mnoho spatnych hesel), NOT_FOUND (cil je offline), TIMEOUT, IO.
APSSH_API int32_t apssh_device_exec(apssh_device* device, const uint8_t* device_id, size_t size, const uint8_t* request_json,
                                    size_t request_size, const uint8_t* input, size_t input_size, const uint8_t* password,
                                    size_t password_size, apssh_buffer* out_result_json, apssh_buffer* out_stdout,
                                    apssh_buffer* out_stderr);
// Zrusi na cili povoleni tohoto zarizeni (pristi prikaz bude znovu chtit heslo). Kdyz povoleni neni, vraci OK.
APSSH_API int32_t apssh_device_end_access(apssh_device* device, const uint8_t* device_id, size_t size, int32_t timeout_ms);

/* APSSH-ACCESS-CDEF-END */

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // APSSH_APSSH_ACCESS_C_H
