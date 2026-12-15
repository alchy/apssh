# @component relay_deploy
# @purpose Sestavi programy apssh.exe a apchat.exe pro Windows ze stejnych commitu jako obraz relay a ulozi je jako jeden balik do relay\dist\.
# @depends -
#
# Pouziti (Windows PowerShell 5.1, z libovolne slozky):
#     relay\deploy\build-windows-client.ps1
#
# Co dela:
#   1. z deploy\Containerfile.apssh-relay vezme ITHACA_LIB_REPOSITORY, ITHACA_LIB_COMMIT,
#      APCHAT_REPOSITORY a APCHAT_COMMIT (pushnuty commit repozitare apssh se slozkami apssh\
#      a apchat\; jmeno ARG zustalo z doby, kdy z nej byl jen apchat),
#   2. zdroje stahne z repozitaru (git fetch --depth 1 <commit>) do docasne slozky MIMO pracovni
#      kopii (%TEMP%\apssh-client-build\<lib7>-<apchat7>): repozitar apssh na APCHAT_COMMIT a do
#      jeho deps\ithaca-lib knihovnu na ITHACA_LIB_COMMIT; podmodul deps/ithaca-lib v APCHAT_COMMIT
#      musi ukazovat prave na ITHACA_LIB_COMMIT (git ls-tree), jinak konec. Pracovni kopii
#      (deps\ithaca-lib, apssh\ ani apchat\) nepouziva - balik nezavisi na necommitnutych souborech,
#   3. prelozi cil apssh z apssh\ s SSH (APSSH_WITH_SSH=ON: exec, listen --allow-exec; libssh
#      zakompilovana v programu) (MSVC, Ninja, Release) se STATICKY linkovanym CRT
#      (CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded) - program nepotrebuje VC++ Redistributable,
#      a cil apchat (apchat\, bez SSH, stejny staticky CRT; apchat_core je v programu - zadna
#      apchat.dll vedle),
#   4. dumpbin /dependents overi u obou programu, ze nezavisi na VCRUNTIME / MSVCP / UCRT ani na
#      zadne DLL vedle sebe (dva samostatne soubory; libssh uvnitr apssh.exe),
#   5. `apssh.exe status` a `apchat.exe status` s prazdnym profilem musi skoncit kodem 0 a
#      `apssh.exe exec` se nesmi hlasit jako "sestaven bez SSH",
#   6. do relay\dist\ ulozi apssh-<verze>-<lib7>-windows-x86_64.zip (apssh.exe, apchat.exe,
#      README.txt pro oba programy, licenses\ - libssh COPYING/BSD/AUTHORS z apssh\3rd-party, Mbed TLS,
#      nlohmann/json, KCP z knihovny) a apssh-windows-x86_64.json (soubor, commity, SHA-256, velikost, verze,
#      zavislosti). Jine soubory v dist\ nemaze - jen predchozi balik apssh-*-windows-x86_64.zip.
#
# Obraz relay soubor z dist\ pribali, jen kdyz commity v JSON odpovidaji ITHACA_LIB_COMMIT
# a APCHAT_COMMIT; jinak sestaveni obrazu skonci chybou. dist\ neni v gitu.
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

# Stahne commit repozitare do slozky (git init + fetch --depth 1), kdyz tam uz neni; overi HEAD.
function Get-Source($folder, $repository, $commit) {
    $have = ''
    if (Test-Path (Join-Path $folder '.git')) {
        $have = (Invoke-Tool "git -C `"$folder`" rev-parse HEAD") | Select-Object -Last 1
    }
    if ($have -ne $commit) {
        if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }
        Write-Host "stahuji $repository @ $commit do $folder ..."
        Invoke-Tool "git init -q `"$folder`"" | Out-Null
        Invoke-Tool "git -C `"$folder`" remote add origin $repository" | Out-Null
        $out = Invoke-Tool "git -C `"$folder`" fetch -q --depth 1 origin $commit"
        if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail "commit $commit nejde stahnout z $repository (je pushnuty?)" }
        $out = Invoke-Tool "git -C `"$folder`" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD"
        if ($LASTEXITCODE -ne 0) { $out | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'checkout selhal' }
    }
    $have = (Invoke-Tool "git -C `"$folder`" rev-parse HEAD") | Select-Object -Last 1
    if ($have -ne $commit) { Fail "zdroje v $folder maji commit $have, cekan $commit" }
}

# Overi, ze program nezavisi na runtime C++ ani na DLL mimo system; vrati seznam zavislosti.
function Test-Dependencies($exe) {
    $deps = @()
    foreach ($line in (Invoke-Tool "dumpbin /nologo /dependents `"$exe`"")) {
        if ($line -match '^\s+(\S+\.dll)\s*$') { $deps += $Matches[1] }
    }
    if ($deps.Count -eq 0) { Fail "dumpbin nevypsal zadne zavislosti $exe (vystup se nepodarilo precist)" }
    $runtime = $deps | Where-Object { $_ -match '^(vcruntime|msvcp|ucrtbase|api-ms-win-crt-|concrt|vcomp)' }
    if ($runtime) { Fail "$exe zavisi na runtime C++: $($runtime -join ', ') (CRT neni staticky)" }
    # Jen DLL systemu: zadna knihovna, ktera by musela lezet vedle programu (apssh-libssh.dll, apchat.dll).
    $system32 = Join-Path $env:SystemRoot 'System32'
    $foreign = $deps | Where-Object { -not (Test-Path (Join-Path $system32 $_)) }
    if ($foreign) { Fail "$exe potrebuje DLL mimo system: $($foreign -join ', ')" }
    Write-Host "zavislosti $(Split-Path -Leaf $exe): $($deps -join ', ')"
    return $deps
}

# --- 1. commity z Containerfile ---------------------------------------------------------------
$Repository = Get-ContainerArg 'ITHACA_LIB_REPOSITORY'
$Commit = Get-ContainerArg 'ITHACA_LIB_COMMIT'
$ChatRepository = Get-ContainerArg 'APCHAT_REPOSITORY'
$ChatCommit = Get-ContainerArg 'APCHAT_COMMIT'
if ($Commit -notmatch '^[0-9a-f]{40}$') { Fail "ITHACA_LIB_COMMIT neni plny commit (40 hex): $Commit" }
if ($ChatCommit -notmatch '^[0-9a-f]{40}$') { Fail "APCHAT_COMMIT neni plny commit (40 hex): $ChatCommit" }
$Short = $Commit.Substring(0, 7)
Write-Host "knihovna: $Repository @ $Commit"
Write-Host "apssh:    $ChatRepository @ $ChatCommit (programy apssh a apchat)"

foreach ($tool in 'git.exe', 'cmake.exe', 'ninja.exe', 'tar.exe') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { Fail "chybi $tool v PATH" }
}

# --- 2. zdroje do docasne slozky mimo pracovni kopii --------------------------------------------
$Work = Join-Path $WorkRoot ($Short + '-' + $ChatCommit.Substring(0, 7))
$ChatRoot = Join-Path $Work 'apssh'
$Source = Join-Path $ChatRoot 'deps\ithaca-lib'
$Build = Join-Path $Work 'build'
$ChatBuild = Join-Path $Work 'build-apchat'
$Stage = Join-Path $Work 'stage'
New-Item -ItemType Directory -Force $Work | Out-Null
$sourcesReady = (Test-Path (Join-Path $Source '.git')) -and (Test-Path (Join-Path $ChatRoot '.git'))
if ($sourcesReady) {
    $sourcesReady = ((Invoke-Tool "git -C `"$ChatRoot`" rev-parse HEAD") | Select-Object -Last 1) -eq $ChatCommit
}
if (-not $sourcesReady) {
    if (Test-Path $ChatRoot) { Remove-Item -Recurse -Force $ChatRoot }
    Get-Source $ChatRoot $ChatRepository $ChatCommit
}
# Podmodul v APCHAT_COMMIT: apchat musi stavet na stejne knihovne jako obraz.
$tree = (Invoke-Tool "git -C `"$ChatRoot`" ls-tree HEAD deps/ithaca-lib") | Select-Object -Last 1
if ($tree -notmatch '^160000 commit ([0-9a-f]{40})\s') { Fail "APCHAT_COMMIT nema podmodul deps/ithaca-lib ($tree)" }
if ($Matches[1] -ne $Commit) { Fail "apchat na $ChatCommit stavi na ithaca-lib $($Matches[1]), obraz na $Commit" }
Get-Source $Source $Repository $Commit

$versionHeader = Get-Content -Raw (Join-Path $Source 'include\ithaca\core\version.h')
$parts = foreach ($part in 'MAJOR', 'MINOR', 'PATCH') {
    if ($versionHeader -notmatch "#define ITHACA_LIB_VERSION_$part (\d+)") { Fail "verze knihovny: chybi $part" }
    $Matches[1]
}
$Version = $parts -join '.'
$chatCmake = Get-Content -Raw (Join-Path $ChatRoot 'apchat\CMakeLists.txt')
if ($chatCmake -notmatch 'project\(apchat VERSION (\d+\.\d+\.\d+)') { Fail 'verze apchat: chybi project(apchat VERSION ...)' }
$ChatVersion = $Matches[1]

# --- 3. preklad -------------------------------------------------------------------------------
Import-MsvcEnvironment
if (-not (Test-Path (Join-Path $Build 'CMakeCache.txt'))) {
    Write-Host 'konfiguruji (Ninja, MSVC, Release, staticky CRT) ...'
    $out = Invoke-Tool ("cmake -S `"$(Join-Path $ChatRoot 'apssh')`" -B `"$Build`" -G Ninja -DCMAKE_BUILD_TYPE=Release " +
        '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded -DCMAKE_POLICY_DEFAULT_CMP0091=NEW ' +
        '-DAPSSH_WITH_SSH=ON -DAPSSH_BUILD_TESTS=OFF')
    if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 30 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'konfigurace CMake selhala' }
}
Write-Host 'prekladam cil apssh ...'
$out = Invoke-Tool "cmake --build `"$Build`" --target apssh"
if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 40 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'preklad selhal' }
$Exe = Join-Path $Build 'apssh.exe'
if (-not (Test-Path $Exe)) { Fail "program nevznikl: $Exe" }

if (-not (Test-Path (Join-Path $ChatBuild 'CMakeCache.txt'))) {
    Write-Host 'konfiguruji apchat (Ninja, MSVC, Release, staticky CRT, bez SSH) ...'
    $out = Invoke-Tool ("cmake -S `"$(Join-Path $ChatRoot 'apchat')`" -B `"$ChatBuild`" -G Ninja -DCMAKE_BUILD_TYPE=Release " +
        '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded -DCMAKE_POLICY_DEFAULT_CMP0091=NEW -DAPCHAT_BUILD_TESTS=OFF')
    if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 30 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'konfigurace CMake (apchat) selhala' }
}
Write-Host 'prekladam cil apchat ...'
$out = Invoke-Tool "cmake --build `"$ChatBuild`" --target apchat"
if ($LASTEXITCODE -ne 0) { $out | Select-Object -Last 40 | ForEach-Object { [Console]::Error.WriteLine($_) }; Fail 'preklad apchat selhal' }
$ChatExe = Join-Path $ChatBuild 'apchat.exe'
if (-not (Test-Path $ChatExe)) { Fail "program nevznikl: $ChatExe" }

# --- 4. zavislosti: jen DLL systemu, zadny VC++ runtime ----------------------------------------
$deps = Test-Dependencies $Exe
$chatDeps = Test-Dependencies $ChatExe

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
$out = Invoke-Tool "`"$ChatExe`" --profile `"$SmokeProfile`" status"
$status = $LASTEXITCODE
$out | ForEach-Object { Write-Host "  | $_" }
if ($status -ne 0) { Fail "apchat.exe status skoncil kodem $status" }
Remove-Item -Recurse -Force $SmokeProfile

# --- 6. balik do relay\dist\ ------------------------------------------------------------------
if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Force $Stage | Out-Null
Copy-Item $Exe (Join-Path $Stage 'apssh.exe')
Copy-Item $ChatExe (Join-Path $Stage 'apchat.exe')
# Licence zakompilovanych knihoven - stejny seznam jako LICENSE_FILES v apssh_relay/downloads.py.
# libssh je v aplikaci apssh (apssh\3rd-party repozitare apssh), ostatni v knihovne.
$AppSource = Join-Path $ChatRoot 'apssh'
$licenses = @(
    @($AppSource, '3rd-party\libssh\COPYING', 'licenses\libssh\COPYING'),
    @($AppSource, '3rd-party\libssh\BSD', 'licenses\libssh\BSD'),
    @($AppSource, '3rd-party\libssh\AUTHORS', 'licenses\libssh\AUTHORS'),
    @($Source, '3rd-party\mbedtls\LICENSE', 'licenses\mbedtls\LICENSE'),
    @($Source, '3rd-party\nlohmann_json\LICENSE.MIT', 'licenses\nlohmann_json\LICENSE.MIT'),
    @($Source, '3rd-party\kcp\LICENSE', 'licenses\kcp\LICENSE'))
foreach ($entry in $licenses) {
    $pair = $entry[1], $entry[2]
    $from = Join-Path $entry[0] $pair[0]
    if (-not (Test-Path $from)) { Fail "ve zdrojich chybi licence $from" }
    $to = Join-Path $Stage $pair[1]
    New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
    Copy-Item $from $to
}
# Pozadavky v README.txt (u Linuxu je doplnuje apssh_relay/downloads.py).
# (Soubor je UTF-8 s BOM, aby Windows PowerShell 5.1 cetl text s diakritikou spravne.)
$requirements = "Windows 10 or 11, x64. Nothing else is needed: the C++ runtime (and libssh in`n" +
                "apssh.exe) are compiled into the two programs. The apchat window opens in your browser."
# Hodnoty podle systemu - stejne klice jako LINUX_README v apssh_relay/downloads.py.
$values = [ordered]@{
    'program'         = '.\apssh.exe'
    'apchat'          = '.\apchat.exe'
    'apchat_start'    = "Double-click apchat.exe (or run .\apchat.exe in PowerShell)."
    'apchat_start_cs' = "Dvojklik na apchat.exe (nebo .\apchat.exe v PowerShellu)."
    'apchat_cli'      = '.\apchat.exe'
    'profile_apssh'   = '%LOCALAPPDATA%\.ithaca-config\apssh'
    'profile_apchat'  = '%LOCALAPPDATA%\.ithaca-config\apchat'
    'separator'       = '\'
}
$text = (Get-Content -Raw -Encoding UTF8 $Readme).Replace('{version}', $Version).Replace('{system}', 'Windows x86_64')
$text = $text.Replace('{requirements}', $requirements).Replace('{commit}', $Commit)
$text = $text.Replace('{apchat_version}', $ChatVersion).Replace('{apchat_commit}', $ChatCommit)
foreach ($key in $values.Keys) { $text = $text.Replace('{' + $key + '}', $values[$key]) }
if ($text -match '\{[a-z_]+\}') { Fail "README.txt: nevyplnene misto $($Matches[0])" }
$text = $text.Replace("`r`n", "`n").Replace("`n", "`r`n")
[IO.File]::WriteAllText((Join-Path $Stage 'README.txt'), $text, (New-Object Text.UTF8Encoding($true)))

New-Item -ItemType Directory -Force $Dist | Out-Null
Get-ChildItem $Dist -Filter "apssh-*-$System.zip" | Remove-Item -Force
$ZipName = "apssh-$Version-$Short-$System.zip"
$Zip = Join-Path $Dist $ZipName
Compress-Archive -Path (Join-Path $Stage '*') -DestinationPath $Zip -CompressionLevel Optimal -Force

$exeHash = Get-Sha256 $Exe
$chatHash = Get-Sha256 $ChatExe
$info = [ordered]@{
    file                = $ZipName
    system              = $System
    programs            = @('apssh', 'apchat')
    library_commit      = $Commit
    version             = $Version
    apchat_commit       = $ChatCommit
    apchat_version      = $ChatVersion
    size                = (Get-Item $Zip).Length
    sha256              = Get-Sha256 $Zip
    program_sha256      = $exeHash
    apchat_sha256       = $chatHash
    built_at            = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    dependencies        = $deps
    apchat_dependencies = $chatDeps
    msvc_runtime        = 'MultiThreaded (staticky)'
}
$json = $info | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $Dist "apssh-$System.json"), $json + "`n", (New-Object Text.UTF8Encoding($false)))

Write-Host ''
Write-Host "hotovo: $Zip"
Write-Host "  velikost $($info.size) B, SHA-256 $($info.sha256)"
Write-Host "  apssh.exe SHA-256 $exeHash"
Write-Host "  apchat.exe SHA-256 $chatHash"
Write-Host "  commit knihovny $Commit, commit apchat $ChatCommit"
