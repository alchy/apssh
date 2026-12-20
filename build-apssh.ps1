# Jednotny build wrapper pro aplikaci apssh (Windows / PowerShell).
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
  build-all        Vyvojovy build (RelWithDebInfo, testy ON, APSSH_ENABLE_TEST_HOOKS=ON) + testy + lint
  build-all prod   Produkcni build (Release, APSSH_ENABLE_TEST_HOOKS=OFF, hardening) + testy + export do dist\apssh\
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
        Invoke-CMakeBuild -Name 'apssh' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'dev' -ExtraArgs @(
            '-DAPSSH_BUILD_TESTS=ON',
            '-DAPSSH_ENABLE_TEST_HOOKS=ON'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
    }
    'build-all-prod' {
        Sync-Submodules
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apssh' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'prod' -ExtraArgs @(
            '-DAPSSH_BUILD_TESTS=ON',
            '-DAPSSH_ENABLE_TEST_HOOKS=OFF'
        )
        Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
        Copy-DistFiles -Component 'apssh' -Files @(
            (Join-Path $BuildDir 'apssh.exe'),
            (Join-Path $BuildDir 'apssh.dll'),
            (Join-Path $BuildDir 'ssh.dll'),
            (Join-Path $BuildDir 'LICENSE-libssh.txt')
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
