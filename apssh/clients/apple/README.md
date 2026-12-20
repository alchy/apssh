# `apssh` – nativní klient pro Apple (macOS 14+ / iOS 17+)

Nativní klient `apssh` ve SwiftUI pro macOS 14+ a iOS 17+ napojený přímo na společné C++20 jádro
`libapssh.dylib` přes C-interop modul `CAPSSH` (`<ithaca/ap/ap_c.h>` + `<apssh/apssh_access_c.h>`).

## 3vrstvá GUI abstrakce nad živým C ABI

Klient neobsahuje duplicitní implementaci protokolu ani SSH – vše deleguje do společného C++ jádra
přes ploché C ABI (`libapssh.dylib`).

1. **`CAPSSH` + `APSSHCoreBridge/`**
   - `CAPSSH` (`module.modulemap` + `shim.h`): systémový C-interop modul zpřístupňující `ap_*` a `apssh_*`.
   - `APSSHSecureEnclaveKeys`: dvojice oddělených EC P-256 klíčů (`.signing` a `.agreement`) nad Apple
     `Security.framework` (`.requireSecureEnclave` v produkci, explicitní `.allowSoftwareFallback` pro
     nepodepsané CLI `swift test`), převod ASN.1 DER podpisu na kanonický 64B Low-S podpis přes C ABI
     `ap_p256_der_to_raw64` a napojení na `ap_device_keys_callbacks` → `ap_device_open_with_keys`.
   - `LiveAPSSHAdapter`: živý adaptér (`role = "client"`, `device_class = "phone"` na iOS / `"computer"`
     na macOS) pokrývající 6stavovou bránu včetně trvalého `pin_mismatch_mitm`, R1 registraci, R2 párování
     i R2 schvalování cizího zařízení (plný 64-hex i formátovaný párovací kód), správu a okamžité odvolání
     zařízení, primární/sekundární X25519 relay piny a vzdálené spuštění SSH příkazu přes E2EE relaci
     (`apssh_device_exec`, `apssh_device_end_access`) s okamžitým nulováním bajtů hesla přes `memset_s`.
2. **`APSSHDesignSystem/`**
   - Sdílené vizuální tokeny (výchozí Deep Graphite Dark `#121316` + Terakota `#B8643B`, 4 klidné palety,
     světlý režim se stropem `<= #EEEEEE` a nulou `#FFFFFF`).
3. **`APSSHLayouts/` + `APSSHApp/`**
   - Produkční `@main APSSHApp` otevírá výhradně živý `LiveAPSSHAdapter` v `Application Support/APSSH`
     s fail-closed chybovou obrazovkou (`APSSHFailClosedErrorView`) při selhání inicializace (žádná falešná
     demo zařízení v produkci) a s `APSSHPrivacyOverlayView` na iOS při `scenePhase != .active`.

## Spuštění testů (macOS CommandLineTools)

```bash
cd apssh/clients/apple && swift test \
  -Xswiftc -F -Xswiftc /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -F -Xlinker /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -rpath -Xlinker /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -rpath -Xlinker /Library/Developer/CommandLineTools/Library/Developer/usr/lib
```
