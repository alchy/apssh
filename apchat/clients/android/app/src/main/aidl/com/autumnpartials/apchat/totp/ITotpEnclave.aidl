// Uzke IPC rozhrani mezi hlavnim procesem APChat a izolovanym procesem `:totp`.
// K_qr, pin6 i fraze se zpracovavaji uvnitr `:totp` procesu; surove TOTP seedy se nikdy
// nevraceji do hlavniho procesu (vyjma jednorazoveho exportu jedne polozky na zadost uzivatele).
package com.autumnpartials.apchat.totp;

interface ITotpEnclave {
    int apiVersion();
    int openVault(String vaultPath, int kdfIterations);
    int createPin(in byte[] pinUtf8);
    int unlockPin(in byte[] pinUtf8, long nowMs);
    int lockVault();
    boolean isUnlocked();
    // Vraci JSON metadat bez tajneho seedu, nebo null pri chybe.
    String addUri(in byte[] otpauthUriUtf8);
    int removeEntry(String entryIdHex);
    // Vraci JSON pole aktualnich TOTP kodu (vyzaduje odemceny trezor), nebo null pri chybe.
    String listCodes(long nowSec);
    // Exportuje vsechny polozky odemceneho trezoru do sifrovaneho binarniho formatu `.aptotp`.
    byte[] exportAptotp(in byte[] passphraseUtf8);
    // Importuje `.aptotp` do odemceneho trezoru; vraci JSON {"added": N, "skipped_duplicates": M}.
    String importAptotp(in byte[] data, in byte[] passphraseUtf8);
    // Exportuje odemceny trezor do offline multi-QR (Base45) chraneneho 6mistnym PINem.
    String exportMultiQr(in byte[] pin6Utf8);
    // Jednorazovy atomicky import multi-QR ramcu (K_qr + pin6 zpracovany uvnitr `:totp`).
    String importMultiQr(in String[] frames, in byte[] qrKeyHexUtf8, in byte[] pin6Utf8);
    // Inkrementalni skladac multi-QR ramcu pro kamerovy skener.
    int multiQrReset();
    String multiQrFeed(String frame);
    String multiQrFinalizeImport(in byte[] qrKeyHexUtf8, in byte[] pin6Utf8);
    // CSPRNG 120-bit prenosova fraze (24 znaku Crockford Base32) jako byte[] (volajici vynuluje).
    byte[] generatePassphrase();
    // Explicitni jednorazovy export jedne polozky jako otpauth://totp/... URI (jen pri odemcenem trezoru).
    byte[] exportEntryUri(String entryIdHex);
    // Vraci JSON {"failed_attempts": N, "lockout_until_ms": M}.
    String backoffStatus();
    String lastError();
}
