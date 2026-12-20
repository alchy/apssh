// Uzke bez-tajemstvi IPC rozhrani mezi hlavnim procesem APChat a izolovanym procesem :totp.
// Zadne PINy, TOTP seedy, otpauth:// URI, .aptotp balicky, multi-QR klice, seznamy kodu
// ani casove razitko z hlavniho procesu nikdy neprechazeji pres Binder IPC.
package com.autumnpartials.apchat.totp;

interface ITotpEnclave {
    // Vraci JSON se stavem enklavy bez jakychkoli tajemstvi:
    // {"api_version":20000,"vault_open":bool,"vault_exists":bool,"unlocked":bool,
    //  "failed_attempts":int,"lockout_until_ms":long,"last_error":"..."}
    String getStatusJson();

    // Okamzite zamkne TOTP trezor v RAM procesu :totp a vynuluje master klic i seedy.
    int lockVault();

    // Overi 6mistny TOTP kod v konstantnim case proti system_clock uvnitr procesu :totp
    // bez exportu jakehokoli seedu do hlavniho procesu (entryIdHex == "" overi vsechny polozky).
    boolean verifyCurrentCode(String entryIdHex, String code6);
}
