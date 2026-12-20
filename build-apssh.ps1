# Jednotny build wrapper pro aplikaci apssh (Windows / PowerShell).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, CMake konfiguraci, preklad,
# kompletni vystup CTest (-V), architektonicky lint, kontrolu sdilene ssh.dll (LGPL-2.1) i SHA-256 artefaktu.
param(
    [Parameter(Position = 0)]
    [string]$Target = 'help',
    [Parameter(Position = 1)]
    [string]$Mode = ''
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\tools\build\common.ps1"

$SrcDir = Join-Path $script:RepoRoot 'apssh'
$BuildDir = Join-Path $script:RepoRoot 'build-apssh'
$LayersJson = Join-Path $SrcDir 'docs\layers.json'

function Show-Usage {
    @"
Pouziti: .\build-apssh.ps1 <target>

Targety:
  check            Overi prostredi (MSVC, CMake, Ninja, Python 3, deps\ithaca-lib)
  clean            Smaze build-apssh\
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, APSSH_ENABLE_TEST_HOOKS=ON, ctest -V) + lint
  build-all prod   Produkcni build (Release, APSSH_ENABLE_TEST_HOOKS=OFF, hardening, ctest -V) + export do dist\apssh\
  build-all-prod   Alias pro ``build-all prod``

Promenne prostredi:
  AP_BUILD_VERBOSE=1            Plny verbose vypis testu a DLL zavislosti (vychozi: 1)
  AP_CMAKE_VERBOSE_COMMANDS=1   Vypis kazdeho kompilacniho prikazu Ninja (vychozi: 0)
"@
}

function Get-ApsshArtifacts {
    return @(
        (Join-Path $BuildDir 'apssh.exe'),
        (Join-Path $BuildDir 'apssh.dll'),
        (Join-Path $BuildDir 'ssh.dll'),
        (Join-Path $BuildDir 'LICENSE-libssh.txt')
    )
}

function Write-ApsshSummary([string]$OutBase) {
    Write-Section "SOUHRN LGPL-2.1 LIBSSH & POUZITI (apssh)"
    Write-Host "  Artefakty:            $OutBase"
    Write-Host "  CLI + Nativni GUI:    $OutBase\apssh.exe [--profile <dir>] [gui|status|register|exec|listen|...]"
    Write-Host "  Dynamicka ssh.dll:    pribalena jako vymenitelna sdilena knihovna + LICENSE-libssh.txt (LGPL-2.1 §6b)"
    Write-Host "  Python SDK:           `$env:PYTHONPATH = '$script:RepoRoot\apssh\python;$script:RepoRoot\deps\ithaca-lib\python'"
    Write-Host "  Dokumentace Pythonu:  $script:RepoRoot\apssh\docs\python.md"
}

if ($Target -eq 'build-all' -and $Mode -eq 'prod') {
    $Target = 'build-all-prod'
}

switch ($Target) {
    'check' {
        Write-BuildBanner 'apssh' 'check'
        Test-CMakeEnv
    }
    'clean' {
        Clear-BuildDir $BuildDir
    }
    'build-all' {
        Sync-Submodules
        Write-BuildBanner 'apssh' 'build-all (dev / RelWithDebInfo, TEST_HOOKS=ON)'
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apssh' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'dev' -ExtraArgs @(
            '-DAPSSH_BUILD_TESTS=ON',
            '-DAPSSH_ENABLE_TEST_HOOKS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
        Write-ArtifactReport -Title "VYVOJOVE ARTEFAKTY ($BuildDir)" -Files (Get-ApsshArtifacts)
        Write-ApsshSummary $BuildDir
    }
    'build-all-prod' {
        Sync-Submodules
        Write-BuildBanner 'apssh' 'build-all prod (Release + hardening, TEST_HOOKS=OFF)'
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apssh' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'prod' -ExtraArgs @(
            '-DAPSSH_BUILD_TESTS=ON',
            '-DAPSSH_ENABLE_TEST_HOOKS=OFF'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
        Copy-DistFiles -Component 'apssh' -Files (Get-ApsshArtifacts)
        Write-ApsshSummary (Join-Path $script:RepoRoot 'dist\apssh')
    }
    { $_ -in @('help', '-h', '--help') } {
        Show-Usage
    }
    default {
        Show-Usage
        Stop-Build "Neznamy target: $Target"
    }
}
