# `apssh` — Nativní klient pro Windows (WinUI 3 / .NET 8)

Nativní desktopový klient **APSSH** pro Windows 10/11 (WinUI 3, Windows App SDK 1.6, `.NET 8`) sdílející stejnou vizuální identitu **Varianta 2** (4 klidné palety Dark `#121316` / Light `≤ #EEEEEE` bez `#FFFFFF`, `APWallpaperLayer`) při **striktním oddělení realmu `apssh` od `apchat`**.

## 3vrstvá GUI abstrakce nad `apssh_c.dll`

1. **`CoreBridge/ApsshInterop.cs`** — P/Invoke nad `apssh_c.dll` (`ap_*` a `apssh_*`) s povinným voláním `ap_buffer_free` na všech větvích a nulováním hesel i citlivých bufferů přes `CryptographicOperations.ZeroMemory`.
2. **`DesignSystem/`** — `APThemeResources.xaml`, `APThemeManager.cs`, `APWallpaperLayer.xaml/.cs` (4 klidné palety: `Terracotta`, `Nocturno`, `NiceDay`, `Slate`).
3. **`Layouts/`** — `MainWindow.xaml/.cs` (`device_list` s destruktivním `Odvolat` vlevo přes potvrzovací dialog, mapa cest Relay + Direct z `apssh_c.dll`, vzhled) a `DeviceRegistrationWizardDialog.xaml/.cs` (striktně oddělený realm `apssh`).

## Postup sestavení (Windows)

```powershell
# 1. Sestavení nativní knihovny apssh_c.dll (MSVC + CMake + Ninja) v kořeni repozitáře
.\build.ps1 build-all

# 2. Sestavení WinUI 3 řešení APSSH.Windows.sln
cd apssh\clients\windows
dotnet restore APSSH.Windows.sln
dotnet build APSSH.Windows.sln -c Release -p:Platform=x64
```
