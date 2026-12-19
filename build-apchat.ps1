# Jednotny build wrapper pro aplikaci apchat (Windows / PowerShell).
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

function Show-Usage {
    @"
Pouziti: .\build-apchat.ps1 <target>

Targety:
  check            Overi prostredi (MSVC, CMake, Ninja, Python 3, deps\ithaca-lib)
  clean            Smaze build-apchat\
  build-all        Vyvojovy build (RelWithDebInfo, testy ON) + testy + lint
  build-all prod   Produkcni build (Release, hardening) + testy + export do dist\apchat\
  build-all-prod   Alias pro ``build-all prod``
"@
}

if ($Target -eq 'build-all' -and $Mode -eq 'prod') {
    $Target = 'build-all-prod'
}

switch ($Target) {
    'check' {
        Test-CMakeEnv
    }
    'clean' {
        Clear-BuildDir $BuildDir
    }
    'build-all' {
        Sync-Submodules
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apchat' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'dev' -ExtraArgs @(
            '-DAPCHAT_BUILD_TESTS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
    }
    'build-all-prod' {
        Sync-Submodules
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apchat' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'prod' -ExtraArgs @(
            '-DAPCHAT_BUILD_TESTS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
        Copy-DistFiles -Component 'apchat' -Files @(
            (Join-Path $BuildDir 'apchat.exe'),
            (Join-Path $BuildDir 'apchat.dll')
        )
    }
    { $_ -in @('help', '-h', '--help') } {
        Show-Usage
    }
    default {
        Show-Usage
        Stop-Build "Neznamy target: $Target"
    }
}
