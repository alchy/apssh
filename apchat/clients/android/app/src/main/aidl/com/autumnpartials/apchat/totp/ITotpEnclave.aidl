// Úzké IPC rozhraní mezi hlavním procesem APChat a izolovaným procesem `:totp`.
// Žádný tajný TOTP seed ani PIN se nesmí nikdy vracet zpět do hlavního procesu.
package com.autumnpartials.apchat.totp;

interface ITotpEnclave {
    int apiVersion();
    int openVault(String vaultPath, int kdfIterations);
    int createPin(in byte[] pinUtf8);
    int unlockPin(in byte[] pinUtf8, long nowMs);
    int lockVault();
    boolean isUnlocked();
    // Vrací JSON metadat bez tajného seedu, nebo null při chybě.
    String addUri(in byte[] otpauthUriUtf8);
    int removeEntry(String entryIdHex);
    // Vrací JSON pole aktuálních TOTP kódů (vyžaduje odemčený trezor), nebo null při chybě.
    String listCodes(long nowSec);
    String lastError();
}
