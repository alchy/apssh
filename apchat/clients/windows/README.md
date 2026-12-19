# APChat — Nativní klient pro Windows (WinUI 3 / .NET 8)

Nativní desktopový klient **APChat** pro Windows 10/11 (WinUI 3, Windows App SDK 1.6, `.NET 8`) s 3vrstvou DRY architekturou (**Varianta 2**) a fyzicky izolovaným TOTP helper procesem.

## Bezpečnostní architektura

- **`APChat.TotpContract`** — čistý C# kontrakt (`ITotpEnclavePort`) bez jakýchkoli nativních vazeb.
- **`APChat.TotpHelper`** — samostatný proces spouštěný fail-closed uvnitř Windows **AppContaineru bez jakýchkoli síťových capabilities** (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`, `CapabilityCount = 0`). Linkuje **výhradně `apchat_totp.dll`** (`apchat_totp_*`) a komunikuje přes lokální **Named Pipe s explicitním `PipeSecurity` ACL na SID aktuálního uživatele** (`PipeOptions.CurrentUserOnly`) a 4B length-prefixed framingem s tvrdým stropem 64 KiB.
- **`APChat.App`** — hlavní WinUI 3 proces linkující **výhradně `apchat_v2.dll`** (`apchat_v2_*`). Nikdy nelinkuje ani nenačítá `apchat_totp.dll`.
- **Hardwarové klíče (TPM 2.0):** `WindowsTpmKeyAdapter` používá Windows CNG `NCrypt` nad `Microsoft Platform Crypto Provider` pro **ECDSA P-256** se striktní fail-closed politikou a odděleným realmem `apchat`.

## Požadavky na sestavení (Windows)

- Windows 10 (19041+) nebo Windows 11 (x64 / ARM64)
- Visual Studio 2022 s workloady:
  - *Desktop development with C++* (MSVC + CMake + Ninja)
  - *Windows application development* (.NET 8 SDK + Windows App SDK / WinUI 3)

## Postup sestavení

1. **Sestavení nativních knihoven (`apchat_v2.dll` a `apchat_totp.dll`) přes `build-apchat.ps1`:**

   ```powershell
   # V kořeni repozitáře (x64 Native Tools Command Prompt / PowerShell)
   .\build-apchat.ps1 check
   .\build-apchat.ps1 build-all
   ```

   Pro produkční hardening build:

   ```powershell
   .\build-apchat.ps1 build-all prod
   ```

2. **Sestavení WinUI 3 řešení `APChat.Windows.sln`:**

   ```powershell
   cd apchat\clients\windows
   dotnet restore APChat.Windows.sln
   dotnet build APChat.Windows.sln -c Release -p:Platform=x64
   ```

3. **Spuštění:**
   Spusťte `APChat.App.exe` (spustí si automaticky `APChat.TotpHelper.exe` při prvním přístupu k TOTP enklávě).
