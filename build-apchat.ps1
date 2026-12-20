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
$CodemapExclude = '3rd-party,vendor,2refactor,.git,.venv,logs,orchestrator_data,node_modules,__pycache__,docs,proposal-eye,proposal-asset-models,.claude,CAPChatTotp,CAPChatV2'

function Invoke-ApchatCodemapLint {
    $codemap = Join-Path $script:RepoRoot 'deps\ithaca-lib\tools\codemap.py'
    Write-BuildInfo 'Spoustim codemap.py --lint (apchat)...'
    & python $codemap --root $SrcDir --lint --layers $LayersJson --exclude $CodemapExclude
    if ($LASTEXITCODE -ne 0) {
        Stop-Build 'codemap.py --lint selhal.'
    }
}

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
        Invoke-ApchatCodemapLint
    }
    'build-all-prod' {
        Sync-Submodules
        Test-CMakeEnv
        Invoke-CMakeBuild -Name 'apchat' -SrcDir $SrcDir -BuildDir $BuildDir -Mode 'prod' -ExtraArgs @(
            '-DAPCHAT_BUILD_TESTS=ON'
        )
        Invoke-ApchatCodemapLint
        Copy-DistFiles -Component 'apchat' -Files @(
            (Join-Path $BuildDir 'apchat.exe'),
            (Join-Path $BuildDir 'apchat-totp-helper.exe'),
            (Join-Path $BuildDir 'apchat_v2.dll'),
            (Join-Path $BuildDir 'apchat_totp.dll'),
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
