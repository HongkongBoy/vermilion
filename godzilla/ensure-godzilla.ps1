# ensure-godzilla.ps1 — 自动准备并启动随包附带的 Godzilla MCP Server。
# 仅检测 Java（不会安装 Java）；Java 不存在时跳过，不阻断 vermilion 启动。
# 首次运行用 Java 工具生成每台机器独立的 MCP token，写入 data.db 与 mcp.token；
# 已有 data.db 中的 token 会保留，兼容旧部署。MCP 端口固定读取 data.db，缺省 9527。
param(
  [string]$BaseDir = (Join-Path $PSScriptRoot '')
)
$ErrorActionPreference = 'Continue'
$BaseDir = [IO.Path]::GetFullPath($BaseDir)
$jar = Join-Path $BaseDir 'godzilla_4.01-mcp-v2.jar'
$headless = Join-Path $BaseDir 'GodzillaMcpHeadless.class'
$prepare = Join-Path $BaseDir 'GodzillaMcpPrepare.class'
$template = Join-Path $BaseDir 'data.template.db'
$dataDb = Join-Path $BaseDir 'data.db'
$tokenFile = Join-Path $BaseDir 'mcp.token'
$portFile = Join-Path $BaseDir 'mcp.port'
$logDir = Join-Path $BaseDir 'logs'

foreach ($required in @($jar, $headless, $prepare)) {
  if (-not (Test-Path $required)) {
    Write-Host "[godzilla] missing bundled file: $([IO.Path]::GetFileName($required)); skip"
    exit 1
  }
}

$java = $null
$javaw = $null
$javaCmd = Get-Command java -ErrorAction SilentlyContinue
if ($javaCmd) { $java = $javaCmd.Source }
$javawCmd = Get-Command javaw -ErrorAction SilentlyContinue
if ($javawCmd) { $javaw = $javawCmd.Source }
if (-not $java -and -not $javaw) {
  Write-Host '[godzilla] Java was not found. Skipping Godzilla MCP (install Java 8 or newer to enable it manually).'
  exit 0
}

if (-not (Test-Path $dataDb)) {
  if (-not (Test-Path $template)) {
    Write-Host '[godzilla] data.db and data.template.db are both missing; skip'
    exit 1
  }
  Copy-Item $template $dataDb -Force
  if (-not (Test-Path $dataDb)) {
    Write-Host '[godzilla] failed to create data.db from template; skip'
    exit 1
  }
  Write-Host '[godzilla] created data.db from the clean bundled template'
}

# 准备/同步 MCP 设置。Java 工具保留已有 token，没有 token 时生成随机 token。
$helperOk = $false
Push-Location $BaseDir
try {
  if ($java) {
    & $java -cp 'godzilla_4.01-mcp-v2.jar;.' GodzillaMcpPrepare data.db mcp.token mcp.port 2>&1 | Out-Host
    if ($LASTEXITCODE -eq 0) { $helperOk = $true }
  } else {
    # 只有 javaw 的少见环境：无法直接取得退出码，用生成的文件判断。
    $helperErr = Join-Path $logDir 'godzilla-helper.err.log'
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $hp = Start-Process -FilePath $javaw -ArgumentList @('-cp', 'godzilla_4.01-mcp-v2.jar;.', 'GodzillaMcpPrepare', 'data.db', 'mcp.token', 'mcp.port') -WorkingDirectory $BaseDir -WindowStyle Hidden -RedirectStandardError $helperErr -PassThru -Wait
    if ($hp -and $hp.ExitCode -eq 0) { $helperOk = $true }
  }
} catch {
  Write-Host "[godzilla] MCP settings preparation failed: $($_.Exception.Message)"
} finally {
  Pop-Location
}
if (-not $helperOk -or -not (Test-Path $tokenFile) -or -not (Test-Path $portFile)) {
  Write-Host '[godzilla] failed to prepare MCP token/port; skip starting Godzilla'
  exit 1
}

$listenPort = 9527
$portText = (Get-Content $portFile -Raw -Encoding UTF8).Trim()
if ($portText -match '^\d+$') { $listenPort = [int]$portText }

$existing = Get-NetTCPConnection -LocalPort $listenPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing) {
  Write-Host "[godzilla] MCP is already listening on port $listenPort; reuse it"
  exit 0
}

New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stdoutLog = Join-Path $logDir 'godzilla.out.log'
$stderrLog = Join-Path $logDir 'godzilla.err.log'
$exe = $java
if (-not $exe) { $exe = $javaw }
try {
  $proc = Start-Process -FilePath $exe -ArgumentList @('-cp', 'godzilla_4.01-mcp-v2.jar;.', 'GodzillaMcpHeadless') -WorkingDirectory $BaseDir -WindowStyle Hidden -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru
} catch {
  Write-Host "[godzilla] failed to start Godzilla MCP: $($_.Exception.Message)"
  exit 1
}

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
  if (Get-NetTCPConnection -LocalPort $listenPort -State Listen -ErrorAction SilentlyContinue) {
    $ready = $true
    break
  }
  if ($proc -and $proc.HasExited) { break }
  Start-Sleep -Milliseconds 500
}
if ($ready) {
  Write-Host "[godzilla] MCP Server started on port $listenPort (pid $($proc.Id))."
  exit 0
}

Write-Host "[godzilla] MCP did not start listening on port $listenPort. Logs: $stdoutLog ; $stderrLog"
if (Test-Path $stderrLog) {
  Get-Content $stderrLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 5 | ForEach-Object { Write-Host "  $_" }
}
exit 1
