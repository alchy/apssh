# APSSH Android klient (Nativní JNI · Varianta 2)

Nativní Android klient pro **APSSH** v Kotlinu + Jetpack Compose s plným C++20 JNI napojením (`libapssh_jni.so`) na `apssh_shared` (`ap_c.h` + `apssh_access_c.h`).

## Architektonické záruky
- **Přísná izolace realmu `apssh` vs `apchat`:** vlastní `applicationId` (`com.autumnpartials.apssh`), vlastní Keystore aliasy (`ap.apssh.device.ecdsa_p256.primary` a `ap.apssh.device.ecdh_p256.agreement`), žádné sdílení registrace zařízení ani klíčů s APChat.
- **Hardwarová kryptografie (minSdk 31+):** dva oddělené EC P-256 klíče v Android Keystore (StrongBox s fallbackem na TEE, fail-closed): podpisový (`PURPOSE_SIGN` + `ap_p256_der_to_raw64` Low-S) a dohodový (`PURPOSE_AGREE_KEY` ECDH), nezávislé 32B X25519 `service_key` piny pro primární i sekundární relay (`relay.example.test:443`, žádné TOFU) a nezavíratelný červený MITM banner při `pin_mismatch_mitm`.
- **Plné klientské a schvalovací funkce (`role = "client"`):** R1 registrace účtu, R2 párování telefonu, R2 schvalování cizích zařízení, okamžité odvolání zařízení (`ap_device_revoke`), mapa cest a vzdálené spuštění SSH příkazu přes E2EE relaci (`apssh_device_exec`, `apssh_device_end_access` s okamžitým nulováním hesla v Kotlinu i C++).
- **Ochrana okna a paměti:** trvalé `WindowManager.LayoutParams.FLAG_SECURE` na okně aktivity a `prctl(PR_SET_DUMPABLE, 0)` při načtení nativní knihovny.
- **Design System (Varianta 2):** 4 klidné palety (`Terracotta`, `Nocturno`, `NiceDay`, `Slate`), Dark výchozí `#121316`, Light tvrdý strop `#EEEEEE` (0 `#FFFFFF`).
