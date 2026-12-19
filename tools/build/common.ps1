# Sdilena logika pro Windows build wrappery (build-apssh.ps1, build-apchat.ps1, build-relay.ps1).
# Nacita se pres `. "$PSScriptRoot\tools\build\common.ps1"`.

$ErrorActionPreference = 'Stop'

$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function Write-Info([string]$Message) { Write-Host "[build] $Message" }
function Write-Warn([string]$Message) { Write-Warning "[build] $Message" }
function Stop-Build([string]$Message) { Write-Error "[build] ERROR: $Message"; exit 1 }

function Import-MsvcEnv {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) {
        return $true
    }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) {
        return $false
    }
    $installPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if (-not $installPath) {
        return $false
    }
    $vsDevCmd = Join-Path $installPath 'Common7\Tools\VsDevCmd.bat'
    if (-not (Test-Path $vsDevCmd)) {
        return $false
    }
    Write-Info "Nacitam MSVC prostredi z $installPath..."
    $envLines = cmd.exe /s /c "`"$vsDevCmd`" -arch=x64 -host_arch=x64 -no_logo && set"
    if ($LASTEXITCODE -ne 0) {
        return $false
    }
    foreach ($line in $envLines) {
        if ($line -match '^([^=]+)=(.*)$') {
            [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process')
        }
    }
    return [bool](Get-Command cl.exe -ErrorAction SilentlyContinue)
}

function Test-Tool([string]$Command, [string]$InstallHint) {
    if (Get-Command $Command -ErrorAction SilentlyContinue) {
        return $true
    }
    Write-Host "[build] CHYBI nastroj: $Command" -ForegroundColor Red
    Write-Host "[build] Instalace:     $InstallHint" -ForegroundColor Yellow
    return $false
}

function Find-Python {
    if (Get-Command python.exe -ErrorAction SilentlyContinue) {
        return 'python.exe'
    }
    if (Get-Command python3.exe -ErrorAction SilentlyContinue) {
        return 'python3.exe'
    }
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        return 'py.exe'
    }
    return $null
}

function Test-Submodule {
    $cmakeFile = Join-Path $script:RepoRoot 'deps\ithaca-lib\CMakeLists.txt'
    if (Test-Path $cmakeFile) {
        return $true
    }
    Write-Host "[build] CHYBI git submodul deps\ithaca-lib" -ForegroundColor Red
    Write-Host "[build] Obnoveni:      git -C `"$script:RepoRoot`" submodule update --init --recursive" -ForegroundColor Yellow
    return $false
}

function Test-CMakeEnv {
    $ok = $true
    if (-not (Test-Tool 'git.exe' 'winget install --id Git.Git -e')) { $ok = $false }
    if (-not (Import-MsvcEnv)) {
        Write-Host "[build] CHYBI MSVC C++ prekladac (cl.exe / Visual Studio Build Tools)" -ForegroundColor Red
        Write-Host "[build] Instalace:     winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override `"--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended`"" -ForegroundColor Yellow
        $ok = $false
    }
    if (-not (Test-Tool 'cmake.exe' 'winget install --id Kitware.CMake -e')) { $ok = $false }
    if (-not (Test-Tool 'ninja.exe' 'winget install --id Ninja-build.Ninja -e')) { $ok = $false }
    if (-not (Find-Python)) {
        Write-Host "[build] CHYBI Python 3 (python.exe)" -ForegroundColor Red
        Write-Host "[build] Instalace:     winget install --id Python.Python.3.12 -e" -ForegroundColor Yellow
        $ok = $false
    }
    if (-not (Test-Submodule)) { $ok = $false }
    if (-not $ok) {
        Stop-Build "Kontrola prostredi selhala (dopln chybejici nastroje vyse)."
    }
    Write-Info "Prostredi OK (MSVC, CMake, Ninja, Python 3)."
}

function Sync-Submodules {
    $cmakeFile = Join-Path $script:RepoRoot 'deps\ithaca-lib\CMakeLists.txt'
    if (-not (Test-Path $cmakeFile)) {
        Write-Info "Inicializuji git submoduly (deps\ithaca-lib)..."
        & git -C $script:RepoRoot submodule update --init --recursive
        if ($LASTEXITCODE -ne 0) { Stop-Build "git submodule update selhal." }
    }
}

function Invoke-CodemapLint([string]$TargetDir, [string]$LayersJson = '') {
    $codemap = Join-Path $script:RepoRoot 'deps\ithaca-lib\tools\codemap.py'
    $python = Find-Python
    if (-not (Test-Path $codemap) -or -not $python) {
        Write-Warn "codemap.py nebo Python nenalezen, preskakuji lint."
        return
    }
    Write-Info "Spoustim codemap.py --lint ($TargetDir)..."
    $argsList = @($codemap, '--root', $TargetDir, '--lint')
    if ($LayersJson -and (Test-Path $LayersJson)) {
        $argsList += @('--layers', $LayersJson)
    }
    if ($python -eq 'py.exe') {
        & py.exe -3 @argsList
    } else {
        & $python @argsList
    }
    if ($LASTEXITCODE -ne 0) { Stop-Build "codemap.py --lint selhal." }
}

function Clear-BuildDir([string]$Dir) {
    if (Test-Path $Dir) {
        Write-Info "Mazu $Dir..."
        Remove-Item -Recurse -Force $Dir
    } else {
        Write-Info "Adresar $Dir neexistuje (jiz cisto)."
    }
}

function Invoke-CMakeBuild([string]$Name, [string]$SrcDir, [string]$BuildDir, [string]$Mode, [string[]]$ExtraArgs = @()) {
    $buildType = if ($Mode -eq 'prod') { 'Release' } else { 'RelWithDebInfo' }
    Write-Info "Konfiguruji $Name ($Mode, $buildType) -> $BuildDir"
    & cmake -S $SrcDir -B $BuildDir -G Ninja "-DCMAKE_BUILD_TYPE=$buildType" @ExtraArgs
    if ($LASTEXITCODE -ne 0) { Stop-Build "CMake konfigurace $Name selhala." }

    Write-Info "Prekladam $Name..."
    & cmake --build $BuildDir
    if ($LASTEXITCODE -ne 0) { Stop-Build "Preklad $Name selhal." }

    Write-Info "Spoustim testy $Name..."
    & ctest --test-dir $BuildDir --output-on-failure
    if ($LASTEXITCODE -ne 0) { Stop-Build "Testy $Name selhaly." }
}

function Copy-DistFiles([string]$Component, [string[]]$Files) {
    $outDir = Join-Path $script:RepoRoot "dist\$Component"
    if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $copied = 0
    foreach ($file in $Files) {
        if (Test-Path $file) {
            Copy-Item -Path $file -Destination $outDir -Force
            $copied++
        }
    }
    if ($copied -eq 0) {
        Stop-Build "Do $outDir nebyly zkopirovany zadne vystupni soubory."
    }
    Write-Info "Produkce ulozena do $outDir ($copied souboru)."
}
