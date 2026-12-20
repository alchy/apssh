// Narrow secret-free IPC contract between the main APChat process (:app) and the isolated :totp process (:totp-enclave).
// Zero PINs, zero TOTP seeds, zero otpauth:// URIs, zero .aptotp bundles, zero multi-QR keys,
// and ZERO wildcard verification oracles (M-12) cross Binder IPC.
package com.autumnpartials.apchat.totp.contract;

interface ITotpEnclave {
    // Returns secret-free JSON snapshot of enclave state:
    // {"api_version":20000,"vault_open":bool,"vault_exists":bool,"unlocked":bool,
    //  "entry_count":int,"failed_attempts":int,"lockout_until_ms":long,"last_error":"..."}
    String getStatusJson();

    // Immediately locks the TOTP vault in :totp RAM and zeroizes master key and seeds.
    int lockVault();

    // Cryptographically shreds the TOTP vault file, destroys the Android Keystore hardware KEK,
    // and clears biometric enrollment during full device wipe (H-21). Returns 0 (AP_OK) on verified wipe.
    int wipeVault();

    // Entry-scoped one-time 6-digit gateway TOTP autofill (M-12):
    // Succeeds ONLY when the :totp vault is currently unlocked AND contains an entry scoped to
    // gatewayHost / accountId (never wildcard, never exports seeds). Returns 6 ASCII digit bytes or empty byte[].
    byte[] requestGatewayTotpCode(String gatewayHost, String accountId);
}
