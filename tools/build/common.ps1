# Sdilena logika pro Windows build wrappery (build-apssh.ps1, build-apchat.ps1, build-relay.ps1).
# Vychozi rezim je PLNE VERBOSE (kompletni vypis prostredi, git stavu, CMake/Ninja, ctest -V / pytest -v,
# SHA-256 kontrolnich souctu a DLL zavislosti).
# Nacita se pres `. "$PSScriptRoot\tools\build\common.ps1"`.

$ErrorActionPreference = 'Stop'

$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:BuildVerbose = if ($env:AP_BUILD_VERBOSE -eq '0') { $false } else { $true }

function Write-Info([string]$Message) { Write-Host "[build] $Message" }
function Write-BuildInfo([string]$Message) { Write-Info $Message }
function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "[build] $Title" -ForegroundColor Cyan
    Write-Host "==============================================================================" -ForegroundColor Cyan
}
function Write-Warn([string]$Message) { Write-Warning "[build] $Message" }
function Stop-Build([string]$Message) { Write-Error "[build] ERROR: $Message"; exit 1 }

function Get-FileSha256Hex([string]$Path) {
    $stream = [System.IO.File]::OpenRead((Resolve-Path -LiteralPath $Path).ProviderPath)
    try {
        $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($stream)
    } finally {
        $stream.Dispose()
    }
    return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

function Format-FileSize([long]$Bytes) {
    if ($Bytes -ge 1MB) {
        return ("{0:N0} B ({1:N2} MiB)" -f $Bytes, ($Bytes / 1MB))
    } elseif ($Bytes -ge 1KB) {
        return ("{0:N0} B ({1:N1} KiB)" -f $Bytes, ($Bytes / 1KB))
    }
    return "$Bytes B"
}

function Write-GitSummary([string]$Label, [string]$Dir) {
    if (-not (Test-Path (Join-Path $Dir '.git'))) {
        Write-Host ("  {0,-18} (neni git repozitar: {1})" -f "${Label}:", $Dir)
        return
    }
    $sha = (& git.exe -C $Dir rev-parse HEAD 2>$null | Select-Object -Last 1)
    $subj = (& git.exe -C $Dir log -1 --format='%cs %s' 2>$null | Select-Object -Last 1)
    $statusLines = @(& git.exe -C $Dir status --porcelain 2>$null)
    $state = if ($statusLines.Count -eq 0) { 'clean' } else { "dirty ($($statusLines.Count) zmenenych/novych souboru)" }
    Write-Host ("  {0,-18} {1} [{2}]" -f "${Label}:", $sha, $state)
    if ($subj) {
        Write-Host ("  {0,-18} {1}" -f "", $subj)
    }
}

function Write-BuildBanner([string]$Component, [string]$TargetDesc) {
    Write-Section "START SESTAVENI: $Component ($TargetDesc)"
    Write-Host ("  Cas startu:        {0}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
    Write-Host ("  Operacni system:   Windows ({0}, {1})" -f [System.Environment]::OSVersion.VersionString, $env:PROCESSOR_ARCHITECTURE)
    Write-Host ("  Koren repozitare:  {0}" -f $script:RepoRoot)
    Write-GitSummary 'Aplikacni repo' $script:RepoRoot
    Write-GitSummary 'ithaca-lib' (Join-Path $script:RepoRoot 'deps\ithaca-lib')
    $cl = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($cl) { Write-Host ("  MSVC cl.exe:       {0}" -f $cl.Source) }
    $cm = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($cm) { Write-Host ("  CMake:             {0} ({1})" -f $cm.Source, ((& cmake.exe --version | Select-Object -First 1))) }
    $nj = Get-Command ninja.exe -ErrorAction SilentlyContinue
    if ($nj) { Write-Host ("  Ninja:             {0} (verze {1})" -f $nj.Source, (& ninja.exe --version)) }
    $py = Find-Python
    if ($py) {
        $pyVer = if ($py -eq 'py.exe') { & py.exe -3 --version } else { & $py --version }
        Write-Host ("  Python 3:          {0} ({1})" -f $py, $pyVer)
    }
}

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

function Invoke-CodemapLint([string]$TargetDir, [string]$LayersJson = '', [string]$Exclude = '') {
    $codemap = Join-Path $script:RepoRoot 'deps\ithaca-lib\tools\codemap.py'
    $python = Find-Python
    if (-not (Test-Path $codemap) -or -not $python) {
        Write-Warn "codemap.py nebo Python nenalezen, preskakuji lint."
        return
    }
    Write-Section "ARCHITEKTONICKY LINT VRSTEV ($TargetDir)"
    $argsList = @($codemap, '--root', $TargetDir, '--lint')
    if ($LayersJson -and (Test-Path $LayersJson)) {
        $argsList += @('--layers', $LayersJson)
    }
    if ($Exclude) {
        $argsList += @('--exclude', $Exclude)
    }
    Write-Info "Prikaz: $python $($argsList -join ' ')"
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

function Write-ArtifactReport([string]$Title, [string[]]$Files) {
    Write-Section $Title
    $idx = 0
    $hasDumpbin = [bool](Get-Command dumpbin.exe -ErrorAction SilentlyContinue)
    foreach ($f in $Files) {
        if (Test-Path $f) {
            $idx++
            $item = Get-Item $f
            Write-Host "  [$idx] $($item.FullName)"
            Write-Host ("      Velikost: {0}" -f (Format-FileSize $item.Length))
            Write-Host ("      SHA-256:  {0}" -f (Get-FileSha256Hex $item.FullName))
            if ($script:BuildVerbose -and $hasDumpbin -and ($item.Extension -in @('.exe', '.dll'))) {
                Write-Host "      Dynamicke knihovny (dumpbin /dependents):"
                foreach ($line in (& dumpbin.exe /nologo /dependents $item.FullName 2>$null)) {
                    if ($line -match '^\s+(\S+\.dll)\s*$') {
                        Write-Host "        - $($matches[1])"
                    }
                }
            }
        }
    }
    if ($idx -eq 0) {
        Write-Warn "Zadne vystupni soubory k zobrazeni."
    }
}

function Invoke-CMakeBuild([string]$Name, [string]$SrcDir, [string]$BuildDir, [string]$Mode, [string[]]$ExtraArgs = @()) {
    $buildType = if ($Mode -eq 'prod') { 'Release' } else { 'RelWithDebInfo' }
    Write-Section "CMAKE KONFIGURACE: $Name (rezim=$Mode, CMAKE_BUILD_TYPE=$buildType)"
    Write-Info "Zdrojovy adresar: $SrcDir"
    Write-Info "Build adresar:    $BuildDir"
    Write-Info "Volby CMake:      -G Ninja -DCMAKE_BUILD_TYPE=$buildType $($ExtraArgs -join ' ')"
    & cmake -S $SrcDir -B $BuildDir -G Ninja "-DCMAKE_BUILD_TYPE=$buildType" @ExtraArgs
    if ($LASTEXITCODE -ne 0) { Stop-Build "CMake konfigurace $Name selhala." }

    Write-Section "KOMPILACE A LINKOVANI: $Name"
    $buildArgs = @('--build', $BuildDir)
    if ($env:AP_CMAKE_VERBOSE_COMMANDS -eq '1') { $buildArgs += '--verbose' }
    & cmake @buildArgs
    if ($LASTEXITCODE -ne 0) { Stop-Build "Preklad $Name selhal." }

    Write-Section "TESTOVACI SADA (CTest): $Name"
    $ctestArgs = @('--test-dir', $BuildDir, '--output-on-failure')
    if ($script:BuildVerbose) { $ctestArgs += '-V' }
    & ctest @ctestArgs
    if ($LASTEXITCODE -ne 0) { Stop-Build "Testy $Name selhaly." }
}

function Copy-DistFiles([string]$Component, [string[]]$Files) {
    $outDir = Join-Path $script:RepoRoot "dist\$Component"
    if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $staged = @()
    foreach ($file in $Files) {
        if (Test-Path $file) {
            $dest = Join-Path $outDir (Split-Path -Leaf $file)
            Copy-Item -Path $file -Destination $dest -Force
            $staged += $dest
        }
    }
    if ($staged.Count -eq 0) {
        Stop-Build "Do $outDir nebyly zkopirovany zadne vystupni soubory."
    }
    Write-ArtifactReport -Title "PRODUKCNI ARTEFAKTY ($outDir — $($staged.Count) souboru)" -Files $staged
}
