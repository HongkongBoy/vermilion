# ensure-webfuzz.ps1: start the bundled replayd sidecar on loopback.
# Writes token.txt and url.txt for the main launcher; never prints the token.
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
$exe = Join-Path $scriptDir 'replayd.exe'
$tokenFile = Join-Path $scriptDir 'token.txt'
$urlFile = Join-Path $scriptDir 'url.txt'
$dataDir = Join-Path $root 'data\replayd'
$stdoutLog = Join-Path $dataDir 'replayd.out.log'
$stderrLog = Join-Path $dataDir 'replayd.err.log'

if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host '[webfuzz] replayd.exe not found; WebFuzz stays disabled.'
    exit 1
}

New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

function Test-ReplaydUrl {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    try {
        $health = Invoke-RestMethod -Uri ($Url.TrimEnd('/') + '/api/health') -Method Get -TimeoutSec 2
        if ($null -eq $health -or $health.status -ne 'ok' -or $null -eq $health.version -or $null -eq $health.proxy) {
            return $false
        }
        # Avoid reusing an unrelated replayd instance that happens to occupy the
        # port: our launcher passes an explicit private data directory.
        $healthData = [System.IO.Path]::GetFullPath([string]$health.dataDir).TrimEnd('\', '/')
        $expectedData = [System.IO.Path]::GetFullPath($dataDir).TrimEnd('\', '/')
        return ($healthData -ieq $expectedData)
    } catch {
        return $false
    }
}

function Get-LiveReplaydProcess {
    $items = @(Get-CimInstance Win32_Process -Filter "Name='replayd.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($dataDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($items.Count -eq 0) { return $null }
    return $items | Sort-Object CreationDate -Descending | Select-Object -First 1
}

function Stop-LiveReplayd {
    param($Processes)
    foreach ($item in @($Processes)) {
        if ($null -ne $item) {
            try { Stop-Process -Id $item.ProcessId -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Get-FreeLoopbackPort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        return $listener.LocalEndpoint.Port
    } finally {
        $listener.Stop()
    }
}

function Read-TrimmedFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    return (Get-Content -LiteralPath $Path -Raw -Encoding ASCII).Trim()
}

# Reuse a healthy process only when the binary has not been replaced since it
# started. Otherwise stop our old instance and start the current binary.
$existingUrl = Read-TrimmedFile $urlFile
$existingToken = Read-TrimmedFile $tokenFile
$live = Get-LiveReplaydProcess
$reuse = $false
if ($live -and $existingUrl -and $existingToken) {
    if (Test-ReplaydUrl $existingUrl) {
        try {
            $exeTime = (Get-Item -LiteralPath $exe).LastWriteTime
            if ($live.CreationDate -and $live.CreationDate -gt $exeTime) { $reuse = $true }
        } catch {
            $reuse = $false
        }
    }
}
if ($reuse) {
    Write-Host "[webfuzz] replayd already running at $existingUrl"
    exit 0
}

if ($live) {
    Write-Host '[webfuzz] stopping stale replayd instance...'
    Stop-LiveReplayd @(Get-CimInstance Win32_Process -Filter "Name='replayd.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($dataDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 })
    Start-Sleep -Milliseconds 600
}

# Reuse the token across restarts. If token.txt was lost but replayd wrote its
# own token file, recover that one; otherwise create a new per-machine token.
$token = $existingToken
$dataTokenFile = Join-Path $dataDir 'token'
if ([string]::IsNullOrWhiteSpace($token)) {
    $token = Read-TrimmedFile $dataTokenFile
}
if ([string]::IsNullOrWhiteSpace($token) -or $token.Length -lt 16) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $token = -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

$uiPort = Get-FreeLoopbackPort
$proxyPort = Get-FreeLoopbackPort
while ($proxyPort -eq $uiPort) { $proxyPort = Get-FreeLoopbackPort }
$url = "http://127.0.0.1:$uiPort"

$previousToken = $env:REPLAYD_TOKEN
$previousQuiet = $env:REPLAYD_QUIET
$env:REPLAYD_TOKEN = $token
$env:REPLAYD_QUIET = '1'
$started = $null
try {
    $replayArgs = @(
        '-listen', "127.0.0.1:$uiPort",
        '-proxy-listen', "127.0.0.1:$proxyPort",
        '-data-dir', ('"{0}"' -f $dataDir),
        '-quiet',
        '-log-level', 'warn'
    )
    $started = Start-Process -FilePath $exe -ArgumentList $replayArgs -WorkingDirectory $root `
        -WindowStyle Hidden -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru
} catch {
    Write-Host "[webfuzz] failed to launch replayd: $($_.Exception.Message)"
    exit 1
} finally {
    if ($null -eq $previousToken) { Remove-Item Env:REPLAYD_TOKEN -ErrorAction SilentlyContinue }
    else { $env:REPLAYD_TOKEN = $previousToken }
    if ($null -eq $previousQuiet) { Remove-Item Env:REPLAYD_QUIET -ErrorAction SilentlyContinue }
    else { $env:REPLAYD_QUIET = $previousQuiet }
}

$healthy = $false
for ($i = 0; $i -lt 200; $i++) {
    if (Test-ReplaydUrl $url) { $healthy = $true; break }
    if ($started -and $started.HasExited) { break }
    Start-Sleep -Milliseconds 300
}
if (-not $healthy) {
    Write-Host "[webfuzz] replayd failed to become healthy. See $stderrLog"
    if (Test-Path -LiteralPath $stderrLog) {
        Get-Content -LiteralPath $stderrLog -Tail 8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $_" }
    }
    if ($started -and -not $started.HasExited) {
        try { Stop-Process -Id $started.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    exit 1
}

[System.IO.File]::WriteAllText($urlFile, $url, [System.Text.Encoding]::ASCII)
[System.IO.File]::WriteAllText($tokenFile, $token, [System.Text.Encoding]::ASCII)
Write-Host "[webfuzz] replayd started at $url (proxy port $proxyPort)"
try {
    $health = Invoke-RestMethod -Uri ($url + '/api/health') -Method Get -TimeoutSec 2
    if (-not $health.proxy.running) {
        Write-Host '[webfuzz] warning: the MITM proxy did not auto-start; start it in the replayd UI.'
    }
} catch {}
exit 0
