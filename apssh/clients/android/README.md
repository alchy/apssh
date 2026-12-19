# APSSH Android klient (Scaffold · Varianta 2)

Nativní Android klient pro **APSSH** postavený v Kotlinu + Jetpack Compose podle závazného katalogu [`apchat/docs/ui-dry-components.md`](../../../apchat/docs/ui-dry-components.md).

## Architektonické záruky
- **Přísná izolace realmu `apssh` vs `apchat`:** vlastní `applicationId` (`com.autumnpartials.apssh`), vlastní Keystore aliasy (`ap.apssh.device.ecdsa_p256.*`), žádné sdílení registrace zařízení ani klíčů s APChat.
- **Kryptografie:** ECDSA P-256 v hardwarové enklávě (Android Keystore / StrongBox, fail-closed), nezávislé X25519 `service_key` piny pro primární i sekundární relay (žádné TOFU).
- **Design System (Varianta 2):** 4 klidné palety (`Terracotta`, `Nocturno`, `NiceDay`, `Slate`), Dark default `#121316`, Light tvrdý strop `#EEEEEE` (0 `#FFFFFF`).
- **Sdílený `APDeviceRegistrationWizard`:** 4krokový průvodce parametrizovaný výhradně pro realm `apssh`.
