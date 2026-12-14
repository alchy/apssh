# @component relay_deploy
# @purpose Sestavi program apssh.exe pro Windows ze stejneho commitu knihovny jako obraz relay a ulozi ho do relay\dist\.
# @depends -
#
# Pouziti (Windows PowerShell 5.1, z libovolne slozky):
#     relay\deploy\build-windows-client.ps1
#
# Co dela:
#   1. z deploy\Containerfile.apssh-relay vezme ITHACA_LIB_REPOSITORY a ITHACA_LIB_COMMIT,
#   2. zdroje knihovny stahne z repozitare (git fetch --depth 1 <commit>) do docasne slozky
#      MIMO repozitar (%TEMP%\apssh-client-build\<commit>); deps\ithaca-lib nepouziva,
#   3. prelozi cil apssh s SSH (ITHACA_LIB_WITH_APSSH_SSH=ON: exec, listen --allow-exec; libssh
#      zakompilovana v programu) (MSVC, Ninja, Release) se STATICKY linkovanym CRT
#      (CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded) - program nepotrebuje VC++ Redistributable,
#   4. dumpbin /dependents overi, ze program nezavisi na VCRUNTIME / MSVCP / UCRT ani na zadne
#      DLL vedle sebe (jediny soubor; libssh uvnitr),
#   5. `apssh.exe status` s prazdnym profilem musi skoncit kodem 0 a `apssh.exe exec` se nesmi
#      hlasit jako "sestaven bez SSH",
#   6. do relay\dist\ ulozi apssh-<verze>-<commit7>-windows-x86_64.zip (apssh.exe, README.txt,
#      licenses\ - libssh COPYING/BSD/AUTHORS, Mbed TLS, nlohmann/json)
#      a apssh-windows-x86_64.json (soubor, commit, SHA-256, velikost, verze, zavislosti).
#
# Obraz relay soubor z dist\ pribali, jen kdyz commit v JSON odpovida ITHACA_LIB_COMMIT;
# jinak sestaveni obrazu skonci chybou. dist\ neni v gitu.
# Pozn.: skript musi bezet ve Windows PowerShell 5.1 (zadne &&, ?: ani ??).

param(
    [string]$WorkRoot = (Join-Path $env:TEMP 'apssh-client-build')
)

$ErrorActionPreference = 'Stop'

$Deploy = Split-Path -Parent $MyInvocation.MyCommand.Path
$RelayRoot = Split-Path -Parent $Deploy
$Dist = Join-Path $RelayRoot 'dist'
$Containerfile = Join-Path $Deploy 'Containerfile.apssh-relay'
$Readme = Join-Path $Deploy 'client-readme.txt'
$System = 'windows-x86_64'

function Fail($message) {
    [Console]::Error.WriteLine("CHYBA: $message")
    exit 1
}

# Spusti program pres cmd.exe se stderr spojenym do stdout (PowerShell 5.1 by radky stderr
# balil do chybovych zaznamu). Navratovy kod je v $LASTEXITCODE.
function Invoke-Tool($commandLine) {
    cmd /d /c "$commandLine 2>&1"
}

# Prostredi MSVC x64 (vcvars64.bat) - stejne jako ithaca-lib-run.ps1.
function Import-MsvcEnvironment {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { Fail 'chybi Visual Studio (vswhere.exe nenalezen)' }
    $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $install) { Fail 'Visual Studio nema prekladac C++ (MSVC x64)' }
    $vcvars = Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path $vcvars)) { Fail "chybi $vcvars" }
    foreach ($line in (cmd /d /c "`"$vcvars`" >nul 2>&1 && set")) {
        if ($line -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
    }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { Fail 'prostredi MSVC se nepodarilo nacist' }
}

function Get-ContainerArg($name) {
    $text = Get-Content -Raw -Encoding UTF8 $Containerfile
    if ($text -notmatch "(?m)^ARG $name=(\S+)\s*$") { Fail "v $Containerfile chybi ARG $name" }
    return $Matches[1]
}

function Get-Sha256($path) {
    # Bez Get-FileHash: z prostredi PowerShellu 7 se jeho modul ve Windows PowerShellu nenacte.
    $stream = [IO.File]::OpenRead((Resolve-Path -LiteralPath $path).ProviderPath)
    try { $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($stream) } finally { $stream.Dispose() }
    return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

# --- 1. commit knihovny z Containerfile ------------------------------------------------------
$Repository = Get-ContainerArg 'ITHACA_LIB_REPOSITORY'
$Commit = Get-ContainerArg 'ITHACA_LIB_COMMIT'
if ($Commit -notmatch '^[0-9a-f]{40}$') { Fail "ITHACA_LIB_COMMIT neni plny commit (40 hex): $Commit" }
$Short = $Commit.Substring(0, 7)
Write-Host "knihovna: $Repository @ $Commit"

foreach ($tool in 'git.exe', 'cmake.exe', 'ninja.exe', 'tar.exe') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { Fail "chybi $tool v PATH" }
}

# --- 2. zdroje do docasne slozky mimo repozitar -----------------------------------------------
$Work = Join-Path $WorkRoot $Commit
$Source = Join-Path $Work 'ithaca-lib'
$Build = Join-Path $Work 'build'
$Stage = Join-Path $Work 'stage'
New-Item -ItemType Directory -Force $Work | Out-Null
$have = ''
if (Test-Path (Join-Path $Source '.git')) {
    $have = (Invoke-Tool "git -C `"$Source`" rev-parse HEAD") | Select-Object -Last 1
}
if ($have -ne $Commit) {
    if (Test-Path $Source) { Remove-Item -Recurse -Force $Source }
    Write-Host "stahuji zdroje do $Source ..."
    Invoke-Tool "git init -q `"$Source`"" | Out-Null
    Invoke-Tool "git -C `"$Source`" remote add origin $Repository" | Out-Null
    $out = Invoke-Tool "git -C `"$Source`" fetch -q --depth 1 origin $Commit"
    if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail "commit $Commit nejde stahnout z $Repository (je pushnuty?)" }
    $out = Invoke-Tool "git -C `"$Source`" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD"
    if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'checkout selhal' }
}
$have = (Invoke-Tool "git -C `"$Source`" rev-parse HEAD") | Select-Object -Last 1
if ($have -ne $Commit) { Fail "zdroje maji commit $have, cekan $Commit" }

$versionHeader = Get-Content -Raw (Join-Path $Source 'include\ithaca\core\version.h')
$parts = foreach ($part in 'MAJOR', 'MINOR', 'PATCH') {
    if ($versionHeader -notmatch "#define ITHACA_LIB_VERSION_$part (\d+)") { Fail "verze knihovny: chybi $part" }
    $Matches[1]
}
$Version = $parts -join '.'

# --- 3. preklad -------------------------------------------------------------------------------
Import-MsvcEnvironment
if (-not (Test-Path (Join-Path $Build 'CMakeCache.txt'))) {
    Write-Host 'konfiguruji (Ninja, MSVC, Release, staticky CRT) ...'
    $out = Invoke-Tool ("cmake -S `"$Source`" -B `"$Build`" -G Ninja -DCMAKE_BUILD_TYPE=Release " +
        '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded -DCMAKE_POLICY_DEFAULT_CMP0091=NEW ' +
        '-DITHACA_LIB_WITH_APSSH=ON -DITHACA_LIB_WITH_APSSH_SSH=ON -DITHACA_LIB_WITH_GUI=OFF -DITHACA_LIB_WITH_AUDIO=OFF ' +
        '-DITHACA_LIB_WITH_MIDI=OFF -DITHACA_LIB_WITH_VIEW3D=OFF -DITHACA_LIB_BUILD_TESTS=OFF')
    if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 30 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'konfigurace CMake selhala' }
}
Write-Host 'prekladam cil apssh ...'
$out = Invoke-Tool "cmake --build `"$Build`" --target apssh"
if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 40 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'preklad selhal' }
$Exe = Join-Path $Build 'examples\apssh\apssh.exe'
if (-not (Test-Path $Exe)) { Fail "program nevznikl: $Exe" }

# --- 4. zavislosti: jen DLL systemu, zadny VC++ runtime ----------------------------------------
$deps = @()
foreach ($line in (Invoke-Tool "dumpbin /nologo /dependents `"$Exe`"")) {
    if ($line -match '^\s+(\S+\.dll)\s*$') { $deps += $Matches[1] }
}
if ($deps.Count -eq 0) { Fail 'dumpbin nevypsal zadne zavislosti (vystup se nepodarilo precist)' }
$runtime = $deps | Where-Object { $_ -match '^(vcruntime|msvcp|ucrtbase|api-ms-win-crt-|concrt|vcomp)' }
if ($runtime) { Fail "program zavisi na runtime C++: $($runtime -join ', ') (CRT neni staticky)" }
# Jen DLL systemu: zadna knihovna, ktera by musela lezet vedle programu (napr. apssh-libssh.dll).
$system32 = Join-Path $env:SystemRoot 'System32'
$foreign = $deps | Where-Object { -not (Test-Path (Join-Path $system32 $_)) }
if ($foreign) { Fail "program potrebuje DLL mimo system: $($foreign -join ', ') (libssh ma byt zakompilovana)" }
Write-Host "zavislosti: $($deps -join ', ')"

# --- 5. zkouska: status s prazdnym profilem ---------------------------------------------------
$SmokeProfile = Join-Path $Work 'profile-smoke'
if (Test-Path $SmokeProfile) { Remove-Item -Recurse -Force $SmokeProfile }
$out = Invoke-Tool "`"$Exe`" --profile `"$SmokeProfile`" status"
$status = $LASTEXITCODE
$out | ForEach-Object { Write-Host "  | $_" }
if ($status -ne 0) { Fail "apssh.exe status skoncil kodem $status" }
# exec bez uctu skonci chybou (255), ale nesmi to byt "sestaven bez SSH".
$out = Invoke-Tool "`"$Exe`" --lang en --profile `"$SmokeProfile`" exec nekdo -- hostname"
$out | ForEach-Object { Write-Host "  | $_" }
if (($out -join "`n") -match 'without SSH') { Fail 'apssh.exe neumi exec (sestaven bez SSH)' }
Remove-Item -Recurse -Force $SmokeProfile

# --- 6. balik do relay\dist\ ------------------------------------------------------------------
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force $Stage | Out-Null
Copy-Item $Exe (Join-Path $Stage 'apssh.exe')
# Licence zakompilovanych knihoven - stejny seznam jako LICENSE_FILES v apssh_relay/downloads.py.
$licenses = @(
    @('3rd-party\libssh\COPYING', 'licenses\libssh\COPYING'),
    @('3rd-party\libssh\BSD', 'licenses\libssh\BSD'),
    @('3rd-party\libssh\AUTHORS', 'licenses\libssh\AUTHORS'),
    @('3rd-party\mbedtls\LICENSE', 'licenses\mbedtls\LICENSE'),
    @('3rd-party\nlohmann_json\LICENSE.MIT', 'licenses\nlohmann_json\LICENSE.MIT'))
foreach ($pair in $licenses) {
    $from = Join-Path $Source $pair[0]
    if (-not (Test-Path $from)) { Fail "ve zdrojich knihovny chybi licence $($pair[0])" }
    $to = Join-Path $Stage $pair[1]
    New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
    Copy-Item $from $to
}
# Pozadavky v README.txt (u Linuxu je doplnuje apssh_relay/downloads.py).
# (Soubor je UTF-8 s BOM, aby Windows PowerShell 5.1 cetl text s diakritikou spravne.)
$requirements = "Windows 10 or 11, x64. Nothing else is needed: the C++ runtime and libssh`n" +
                "are compiled into the program (a single apssh.exe)."
$text = (Get-Content -Raw -Encoding UTF8 $Readme).Replace('{version}', $Version).Replace('{system}', 'Windows x86_64')
$text = $text.Replace('{requirements}', $requirements)
$text = $text.Replace('{commit}', $Commit).Replace('{program}', '.\apssh.exe').Replace("`r`n", "`n").Replace("`n", "`r`n")
[IO.File]::WriteAllText((Join-Path $Stage 'README.txt'), $text, (New-Object Text.UTF8Encoding($true)))

New-Item -ItemType Directory -Force $Dist | Out-Null
Get-ChildItem $Dist -Filter "apssh-*-$System.zip" | Remove-Item -Force
$ZipName = "apssh-$Version-$Short-$System.zip"
$Zip = Join-Path $Dist $ZipName
Compress-Archive -Path (Join-Path $Stage '*') -DestinationPath $Zip -CompressionLevel Optimal -Force

$exeHash = Get-Sha256 $Exe
$info = [ordered]@{
    file              = $ZipName
    system            = $System
    library_commit    = $Commit
    version           = $Version
    size              = (Get-Item $Zip).Length
    sha256            = Get-Sha256 $Zip
    program_sha256    = $exeHash
    built_at          = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    dependencies      = $deps
    msvc_runtime      = 'MultiThreaded (staticky)'
}
$json = $info | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $Dist "apssh-$System.json"), $json + "`n", (New-Object Text.UTF8Encoding($false)))

Write-Host ''
Write-Host "hotovo: $Zip"
Write-Host "  velikost $($info.size) B, SHA-256 $($info.sha256)"
Write-Host "  apssh.exe SHA-256 $exeHash"
Write-Host "  commit knihovny $Commit"
