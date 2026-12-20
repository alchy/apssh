# Jednotny build wrapper pro ap-relay (Windows / PowerShell) s podporou vzdaleneho Linux buildu (--remote / --key).
# Vychozi rezim je PLNE VERBOSE: vypisuje stav prostredi a gitu, instalaci zavislosti, kompletni
# vystup pytest (-v), architektonicky lint, podrobnosti sestaveneho kontejneru vcetne SHA-256 manifestu
# klientskych baliku ke stazeni a kontrolu / vypis Zero-TOFU X25519 klice relaye v DNS TXT.
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments = @()
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\tools\build\common.ps1"

$SrcDir = Join-Path $script:RepoRoot 'relay'
$BuildDir = Join-Path $script:RepoRoot 'build-relay'
$VenvDir = Join-Path $BuildDir '.venv'
$LayersJson = Join-Path $SrcDir 'layers.json'
$DnsHelper = Join-Path $script:RepoRoot 'tools\build\check_relay_dns.py'

$RemoteHost = if ($env:AP_RELAY_BUILD_HOST) { $env:AP_RELAY_BUILD_HOST } else { '' }
$SshKey = if ($env:AP_RELAY_BUILD_KEY) { $env:AP_RELAY_BUILD_KEY } else { '' }
$RelayPublicHost = if ($env:AP_RELAY_PUBLIC_HOST) { $env:AP_RELAY_PUBLIC_HOST } else { '' }
$ImageTag = 'localhost/ap-relay:latest'

function Show-Usage {
    @"
Pouziti: .\build-relay.ps1 [volby] <target>

Targety:
  check                  Overi prostredi (Python 3, git, deps\ithaca-lib, podman nebo ssh pro --remote)
  clean                  Smaze build-relay\
  build-all              Submoduly + .venv v build-relay\.venv + pytest -v + codemap.py --lint
  build-all prod         Testy + lint + stavba kontejneru + vypis SHA-256 manifestu + kontrola DNS TXT klice
  build-all-prod         Alias pro ``build-all prod``
  check-dns <domena>     Nacte zivy /ap/v1/compat z <domena>, zkontroluje TXT _ap.<domena> a vypise DNS zaznam

Volby:
  --remote <user@host>   Vzdaleny Linux host pro stavbu kontejneru (nebo env AP_RELAY_BUILD_HOST)
  --key <cesta-k-klici>  SSH klic pro pripojeni k --remote (nebo env AP_RELAY_BUILD_KEY)
  --relay-host <domena>  Verejne jmeno nasazeneho relaye pro kontrolu Zero-TOFU DNS TXT klice (env AP_RELAY_PUBLIC_HOST)
  --tag <tag>            Tag vysledneho kontejneru (vychozi: localhost/ap-relay:latest)

Promenne prostredi:
  AP_BUILD_VERBOSE=1     Plny verbose vypis pytest -v a inspekce obrazu (vychozi: 1)
  AP_LIBRARY=<cesta>     Volitelna cesta ke zkompilovane ap.dll pro zive C++ E2E testy
"@
}

$Positional = @()
for ($i = 0; $i -lt $Arguments.Count; $i++) {
    $arg = $Arguments[$i]
    switch ($arg) {
        '--remote' {
            if ($i + 1 -ge $Arguments.Count) { Stop-Build "--remote vyzaduje hodnotu <user@host>" }
            $RemoteHost = $Arguments[++$i]
        }
        '--key' {
            if ($i + 1 -ge $Arguments.Count) { Stop-Build "--key vyzaduje cestu k SSH klici" }
            $SshKey = $Arguments[++$i]
        }
        '--relay-host' {
            if ($i + 1 -ge $Arguments.Count) { Stop-Build "--relay-host vyzaduje verejnou domenu relaye" }
            $RelayPublicHost = $Arguments[++$i]
        }
        '--tag' {
            if ($i + 1 -ge $Arguments.Count) { Stop-Build "--tag vyzaduje nazev tagu" }
            $ImageTag = $Arguments[++$i]
        }
        { $_ -in @('-h', '--help', 'help') } {
            Show-Usage
            exit 0
        }
        default {
            $Positional += $arg
        }
    }
}

$Target = if ($Positional.Count -ge 1) { $Positional[0] } else { 'help' }
$Mode = if ($Positional.Count -ge 2) { $Positional[1] } else { '' }
if ($Target -eq 'build-all' -and $Mode -eq 'prod') {
    $Target = 'build-all-prod'
}

function Invoke-DnsHelper([string]$HostName) {
    $py = Find-Python
    if (-not $py) { Stop-Build "Chybi Python 3 pro kontrolu DNS." }
    if ($py -eq 'py.exe') {
        & py.exe -3 $DnsHelper '--host' $HostName
    } else {
        & $py $DnsHelper '--host' $HostName
    }
}

function Test-RelayEnv {
    $ok = $true
    if (-not (Test-Tool 'git.exe' 'winget install --id Git.Git -e')) { $ok = $false }
    if (-not (Find-Python)) {
        Write-Host "[build] CHYBI Python 3 (python.exe)" -ForegroundColor Red
        Write-Host "[build] Instalace:     winget install --id Python.Python.3.12 -e" -ForegroundColor Yellow
        $ok = $false
    }
    if (-not (Test-Submodule)) { $ok = $false }
    if ($RemoteHost) {
        if (-not (Test-Tool 'ssh.exe' 'Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0')) { $ok = $false }
        if (-not (Test-Tool 'scp.exe' 'Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0')) { $ok = $false }
        if (-not (Test-Tool 'tar.exe' 'tar.exe je soucasti Windows 10/11 (System32\tar.exe)')) { $ok = $false }
        if ($SshKey -and -not (Test-Path $SshKey)) {
            Write-Host "[build] CHYBI SSH klic: $SshKey" -ForegroundColor Red
            $ok = $false
        }
    } else {
        if (-not (Test-Tool 'podman.exe' 'winget install --id RedHat.Podman -e   # nebo pouzij: --remote <user@host>')) { $ok = $false }
    }
    if (-not $ok) {
        Stop-Build "Kontrola prostredi pro relay selhala (dopln chybejici nastroje vyse)."
    }
    if ($RemoteHost) {
        Write-Info "Prostredi relay OK (remote build host: $RemoteHost, tag: $ImageTag)."
    } else {
        Write-Info "Prostredi relay OK (lokalni podman, tag: $ImageTag)."
    }
}

function Invoke-RelayTests {
    Write-Section "PYTHON PROSTREDI & ZAVISLOSTI (relay)"
    New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
    $venvPython = Join-Path $VenvDir 'Scripts\python.exe'
    $venvPip = Join-Path $VenvDir 'Scripts\pip.exe'
    $venvPytest = Join-Path $VenvDir 'Scripts\pytest.exe'
    if (-not (Test-Path $venvPython)) {
        Write-Info "Vytvarim Python .venv v $VenvDir..."
        $py = Find-Python
        if ($py -eq 'py.exe') { & py.exe -3 -m venv $VenvDir } else { & $py -m venv $VenvDir }
        if ($LASTEXITCODE -ne 0) { Stop-Build "Vytvoreni .venv selhalo." }
    }
    Write-Info "Instaluji / aktualizuji zavislosti relay[test] v $VenvDir..."
    if ($script:BuildVerbose) {
        & $venvPip install --upgrade pip
        & $venvPip install -e "$SrcDir[test]"
    } else {
        & $venvPip install --quiet --upgrade pip
        & $venvPip install --quiet -e "$SrcDir[test]"
    }
    if ($LASTEXITCODE -ne 0) { Stop-Build "Instalace relay[test] selhala." }

    Write-Section "TESTOVACI SADA (pytest): relay"
    $pytestArgs = @()
    if ($script:BuildVerbose) { $pytestArgs += '-v' }
    Push-Location $SrcDir
    try {
        & $venvPytest @pytestArgs
        if ($LASTEXITCODE -ne 0) { Stop-Build "pytest v relay selhal." }
    } finally {
        Pop-Location
    }
    Invoke-CodemapLint -TargetDir $SrcDir -LayersJson $LayersJson
}

function Initialize-RelayBuildSources {
    Write-Section "PRIPRAVA ZDROJOVYCH ARCHIVU PRO KONTEJNER"
    $buildSrc = Join-Path $SrcDir '.build-src'
    if (Test-Path $buildSrc) { Remove-Item -Recurse -Force $buildSrc }
    New-Item -ItemType Directory -Force -Path $buildSrc | Out-Null

    $appsCommit = (& git.exe -C $script:RepoRoot rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $appsCommit -notmatch '^[0-9a-f]{40}$') {
        Stop-Build "Neplatny APPS_COMMIT: $appsCommit"
    }
    $libDir = Join-Path $script:RepoRoot 'deps\ithaca-lib'
    $libCommit = (& git.exe -C $libDir rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $libCommit -notmatch '^[0-9a-f]{40}$') {
        Stop-Build "Neplatny ITHACA_LIB_COMMIT: $libCommit"
    }

    Write-Info "APPS_COMMIT:       $appsCommit"
    Write-Info "ITHACA_LIB_COMMIT: $libCommit"

    $appsArchive = Join-Path $buildSrc 'apps-src.tar.gz'
    & git.exe -C $script:RepoRoot archive --format=tar.gz -o $appsArchive $appsCommit apssh apchat
    if ($LASTEXITCODE -ne 0) { Stop-Build "git archive aplikaci selhal." }
    Write-Info ("  apps-src.tar.gz:       {0}, SHA-256 {1}" -f (Format-FileSize (Get-Item $appsArchive).Length), (Get-FileSha256Hex $appsArchive))

    $libArchive = Join-Path $buildSrc 'ithaca-lib-src.tar.gz'
    & git.exe -C $libDir archive --format=tar.gz -o $libArchive $libCommit
    if ($LASTEXITCODE -ne 0) { Stop-Build "git archive ithaca-lib selhal." }
    Write-Info ("  ithaca-lib-src.tar.gz: {0}, SHA-256 {1}" -f (Format-FileSize (Get-Item $libArchive).Length), (Get-FileSha256Hex $libArchive))

    return @{ AppsCommit = $appsCommit; LibCommit = $libCommit; BuildSrc = $buildSrc }
}

function Write-RelayContainerSummary([string]$ModeLabel, [string]$ImageId, [string]$ManifestJson, [hashtable]$SrcInfo) {
    $outDir = Join-Path $script:RepoRoot 'dist\relay'
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $hostLabel = if ($RemoteHost) { $RemoteHost } else { 'localhost' }
    Set-Content -Path (Join-Path $outDir 'build-info.txt') -Value "image=$ImageTag`nimage_id=$ImageId`nmode=$ModeLabel`nhost=$hostLabel`napps_commit=$($SrcInfo.AppsCommit)`nithaca_lib_commit=$($SrcInfo.LibCommit)"

    Write-Section "SOUHRN OBRAZU KONTEJNERU & MANIFESTU STAZENI"
    Write-Host "  Tag obrazu:        $ImageTag"
    Write-Host "  ID obrazu:         $ImageId"
    Write-Host "  Misto sestaveni:   $hostLabel"
    Write-Host "  APPS_COMMIT:       $($SrcInfo.AppsCommit)"
    Write-Host "  ITHACA_LIB_COMMIT: $($SrcInfo.LibCommit)"
    Write-Host "  Metadata ulozena:  $outDir\build-info.txt"

    if ($ManifestJson) {
        $manifestPath = Join-Path $outDir 'manifest.json'
        Set-Content -Path $manifestPath -Value $ManifestJson -Encoding UTF8
        Write-Host "  Manifest ulozen:   $manifestPath"
        $m = $ManifestJson | ConvertFrom-Json
        $idx = 0
        foreach ($f in $m.files) {
            $idx++
            Write-Host "    [$idx] $($f.file) ($($f.system), glibc>=$($f.glibc))"
            Write-Host ("        Velikost: {0}" -f (Format-FileSize ([long]$f.size)))
            Write-Host "        SHA-256:  $($f.sha256)"
        }
    }

    if ($RelayPublicHost) {
        Invoke-DnsHelper $RelayPublicHost
    } else {
        Write-Section "KONTROLA ZERO-TOFU KLICE SLUZBY & DNS TXT ZAZNAMU"
        Write-Host "  Pro zobrazeni / kontrolu verejneho X25519 klice a DNS TXT zaznamu spustte:"
        Write-Host "    .\build-relay.ps1 check-dns <verejna-domena-relaye>"
        Write-Host "  (nebo pri stavbe pridejte volbu: --relay-host <verejna-domena-relaye>)"
    }
}

function Invoke-RemoteContainerBuild {
    if ($ImageTag -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$') { Stop-Build "Neplatny tvar tagu kontejneru: $ImageTag" }
    if ($RemoteHost -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._@:-]*$') { Stop-Build "Neplatny tvar vzdaleneho hostu: $RemoteHost" }

    $srcInfo = Initialize-RelayBuildSources
    $tmpTar = Join-Path $BuildDir 'relay-context.tar.gz'
    if (Test-Path $tmpTar) { Remove-Item -Force $tmpTar }
    $imageId = 'neznamy'
    $manifestJson = ''
    try {
        Write-Section "VZDALENA STAVBA KONTEJNERU ($ImageTag na $RemoteHost)"
        Write-Info "Balim cisty kontext relay\ + git archive zdroju (bez tajemstvi)..."
        & tar.exe -C $SrcDir -czf $tmpTar `
            --exclude='.venv' --exclude='__pycache__' --exclude='*.pyc' `
            --exclude='.env*' --exclude='*.env' --exclude='secrets' --exclude='*secret*.conf' --exclude='*.key' `
            --exclude='*.pem' --exclude='.git' --exclude='tests' .
        if ($LASTEXITCODE -ne 0) { Stop-Build "tar selhal." }

        $sshArgs = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new')
        if ($SshKey) { $sshArgs += @('-i', $SshKey) }

        $remoteTmp = "/tmp/ap-relay-context-$([Guid]::NewGuid().ToString('N')).tar.gz"
        Write-Info "Prenasim cisty kontext na $RemoteHost..."
        & scp.exe @sshArgs -- $tmpTar "${RemoteHost}:${remoteTmp}"
        if ($LASTEXITCODE -ne 0) { Stop-Build "scp na $RemoteHost selhal." }

        Write-Info "Stavim kontejner $ImageTag na $RemoteHost..."
        $remoteCmd = "set -euo pipefail; WORK=`$(mktemp -d /tmp/ap-relay-build.XXXXXX); trap 'rm -rf `"`$WORK`" `"$remoteTmp`"' EXIT; tar -xzf `"$remoteTmp`" -C `"`$WORK`"; mkdir -p `"`$WORK/dist`" `"`$WORK/.build-src`"; podman build --format docker --build-arg ITHACA_LIB_COMMIT=$($srcInfo.LibCommit) --build-arg APPS_COMMIT=$($srcInfo.AppsCommit) -t '$ImageTag' -f `"`$WORK/deploy/Containerfile.ap-relay`" `"`$WORK`""
        & ssh.exe @sshArgs -- $RemoteHost $remoteCmd
        if ($LASTEXITCODE -ne 0) { Stop-Build "Vzdalena stavba kontejneru na $RemoteHost selhala." }

        $imageId = ((& ssh.exe @sshArgs -- $RemoteHost "podman image inspect '$ImageTag' --format '{{.Id}}'" 2>$null) -join '').Trim()
        $manifestJson = ((& ssh.exe @sshArgs -- $RemoteHost "podman run --rm --entrypoint python '$ImageTag' -c `"import pathlib; print(pathlib.Path('/opt/ap/download/manifest.json').read_text())`"" 2>$null) -join "`n").Trim()
    } finally {
        if (Test-Path $tmpTar) { Remove-Item -Force $tmpTar }
        if (Test-Path $srcInfo.BuildSrc) { Remove-Item -Recurse -Force $srcInfo.BuildSrc }
    }

    Write-RelayContainerSummary -ModeLabel 'remote' -ImageId $imageId -ManifestJson $manifestJson -SrcInfo $srcInfo
}

function Invoke-LocalContainerBuild {
    $distDir = Join-Path $SrcDir 'dist'
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $srcInfo = Initialize-RelayBuildSources
    try {
        Write-Section "LOKALNI STAVBA KONTEJNERU ($ImageTag)"
        & podman.exe build --format docker `
            --build-arg "ITHACA_LIB_COMMIT=$($srcInfo.LibCommit)" `
            --build-arg "APPS_COMMIT=$($srcInfo.AppsCommit)" `
            -t $ImageTag -f (Join-Path $SrcDir 'deploy\Containerfile.ap-relay') $SrcDir
        if ($LASTEXITCODE -ne 0) { Stop-Build "podman build selhal." }
    } finally {
        if (Test-Path $srcInfo.BuildSrc) { Remove-Item -Recurse -Force $srcInfo.BuildSrc }
    }
    $imageId = ((& podman.exe image inspect $ImageTag --format '{{.Id}}' 2>$null) -join '').Trim()
    $manifestJson = ((& podman.exe run --rm --entrypoint python $ImageTag -c "import pathlib; print(pathlib.Path('/opt/ap/download/manifest.json').read_text())" 2>$null) -join "`n").Trim()
    Write-RelayContainerSummary -ModeLabel 'local' -ImageId $imageId -ManifestJson $manifestJson -SrcInfo $srcInfo
}

switch ($Target) {
    'check' {
        Write-BuildBanner 'ap-relay' 'check'
        Test-RelayEnv
    }
    'clean' {
        Clear-BuildDir $BuildDir
    }
    'check-dns' {
        $targetHost = if ($Mode) { $Mode } else { $RelayPublicHost }
        if (-not $targetHost) { Stop-Build "Pouziti: .\build-relay.ps1 check-dns <verejna-domena-relaye>" }
        Invoke-DnsHelper $targetHost
    }
    'build-all' {
        Sync-Submodules
        Write-BuildBanner 'ap-relay' 'build-all (pytest -v + codemap --lint)'
        Test-RelayEnv
        Invoke-RelayTests
        if ($RelayPublicHost) { Invoke-DnsHelper $RelayPublicHost }
    }
    'build-all-prod' {
        Sync-Submodules
        Write-BuildBanner 'ap-relay' "build-all prod (testy + lint + kontejner $ImageTag)"
        Test-RelayEnv
        Invoke-RelayTests
        if ($RemoteHost) {
            Invoke-RemoteContainerBuild
        } else {
            Invoke-LocalContainerBuild
        }
    }
    'help' {
        Show-Usage
    }
    default {
        Show-Usage
        Stop-Build "Neznamy target: $Target"
    }
}
