# Jednotny build wrapper pro aplikaci apchat (Windows / PowerShell).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, CMake konfiguraci, preklad,
# kompletni vystup CTest (-V), architektonicky lint, izolaci TOTP enklavy i SHA-256 artefaktu.
param(
    [Parameter(Position = 0)]
    [string]$Target = 'help',
    [Parameter(Position = 1)]
    [string]$Mode = ''
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\tools\build\common.ps1"

$SrcDir = Join-Path $script:RepoRoot 'apchat'
$BuildDir = Join-Path $script:RepoRoot 'build-apchat'
$LayersJson = Join-Path $SrcDir 'docs\layers.json'
$CodemapExclude = '3rd-party,vendor,2refactor,.git,.venv,logs,orchestrator_data,node_modules,__pycache__,docs,proposal-eye,proposal-asset-models,.claude,CAPChatTotp,CAPChatV2'

function Show-Usage {
    @"
Pouziti: .\build-apchat.ps1 <target>

Targety:
  check            Overi prostredi (MSVC, CMake, Ninja, Python 3, deps\ithaca-lib)
  clean            Smaze build-apchat\
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, ctest -V) + lint + vypis artefaktu
  build-all prod   Produkcni build (Release, hardening, ctest -V) + lint + export do dist\apchat\
  build-all-prod   Alias pro ``build-all prod``

Promenne prostredi:
  AP_BUILD_VERBOSE=1            Plny verbose vypis testu a DLL zavislosti (vychozi: 1)
  AP_CMAKE_VERBOSE_COMMANDS=1   Vypis kazdeho kompilacniho prikazu Ninja (vychozi: 0)
"@
}

function Get-ApchatArtifacts {
    return @(
        (Join-Path $BuildDir 'apchat.exe'),
        (Join-Path $BuildDir 'apchat-totp-helper.exe'),
        (Join-Path $BuildDir 'apchat_v2.dll'),
        (Join-Path $BuildDir 'apchat_totp.dll'),
        (Join-Path $BuildDir 'apchat.dll')
    )
}

function Write-ApchatSummary([string]$OutBase) {
    Write-Section "SOUHRN IZOLACE TOTP ENKLAVY & POUZITI (apchat)"
    Write-Host "  Artefakty:            $OutBase"
    Write-Host "  Desktop GUI + CLI:    $OutBase\apchat.exe [--profile <dir>] [window|status|register|...]"
    Write-Host "  Izolovana enklava:    $OutBase\apchat-totp-helper.exe (0 SQLite, 0 apchat_v2, 0 sitovych symbolu)"
    Write-Host "  Python SDK (v2+TOTP): `$env:PYTHONPATH = '$script:RepoRoot\apchat\python;$script:RepoRoot\deps\ithaca-lib\python'"
    Write-Host "  Dokumentace Pythonu:  $script:RepoRoot\apchat\docs\python.md"
}

if ($Target -eq 'build-all' -and $Mode -eq 'prod') {
    $Target = 'build-all-prod'
}

switch ($Target) {
    'check' {
        Write-BuildBanner 'apchat' 'check'
        Test-CMakeEnv
    }
    'clean' {
        Clear-BuildDir $BuildDir
    }
    'build-all' {
        Sync-Submodules
        Write-BuildBanner 'apchat' 'build-all (dev / RelWithDebInfo)'
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apchat' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'dev' -ExtraArgs @(
            '-DAPCHAT_BUILD_TESTS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson -Exclude $CodemapExclude
        Write-ArtifactReport -Title "VYVOJOVE ARTEFAKTY ($BuildDir)" -Files (Get-ApchatArtifacts)
        Write-ApchatSummary $BuildDir
    }
    'build-all-prod' {
        Sync-Submodules
        Write-BuildBanner 'apchat' 'build-all prod (Release + hardening)'
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apchat' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'prod' -ExtraArgs @(
            '-DAPCHAT_BUILD_TESTS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson -Exclude $CodemapExclude
        Copy-DistFiles -Component 'apchat' -Files (Get-ApchatArtifacts)
        Write-ApchatSummary (Join-Path $script:RepoRoot 'dist\apchat')
    }
    { $_ -in @('help', '-h', '--help') } {
        Show-Usage
    }
    default {
        Show-Usage
        Stop-Build "Neznamy target: $Target"
    }
}
