# ensure-minihunt.ps1 — 检测 Python 并启动 minihunt MCP Server（127.0.0.1:8801）。
# 只检测 Python，不安装 Python；Python 不存在或版本低于 3.10 时跳过。
# 如果 frida 或其他 requirements.txt 依赖缺失，会自动执行 pip install：
#   需要 Python 自带 pip 且能访问网络。发布包中的 minihunt/frida/ 只是 Frida 注入脚本
#   与微信版本偏移配置，不是 Python 的 frida 包。
param(
  [string]$BaseDir = (Join-Path $PSScriptRoot '')
)
$ErrorActionPreference = 'Continue'
$BaseDir = [IO.Path]::GetFullPath($BaseDir)
$server = Join-Path $BaseDir 'mcp_server.py'
$requirements = Join-Path $BaseDir 'requirements.txt'
$logDir = Join-Path $BaseDir 'logs'

if (-not (Test-Path $server)) {
  Write-Host '[minihunt] mcp_server.py not found; skip minihunt'
  exit 1
}

$python = $null
$pythonPrefix = @()
$cmd = Get-Command python -ErrorAction SilentlyContinue
if ($cmd) {
  & $cmd.Source --version *> $null
  if ($LASTEXITCODE -eq 0) { $python = $cmd.Source }
}
if (-not $python) {
  $py = Get-Command py -ErrorAction SilentlyContinue
  if ($py) {
    & $py.Source -3 --version *> $null
    if ($LASTEXITCODE -eq 0) {
      $python = $py.Source
      $pythonPrefix = @('-3')
    }
  }
}
if (-not $python) {
  Write-Host '[minihunt] Python 3 was not found. Skipping minihunt MCP (install Python 3.10+ to enable it).'
  exit 0
}

& $python @pythonPrefix -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host '[minihunt] Python 3.10+ is required; the detected Python is older. Skipping minihunt MCP.'
  exit 0
}

$existing = Get-NetTCPConnection -LocalPort 8801 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($existing) {
  Write-Host '[minihunt] MCP server is already listening on 127.0.0.1:8801; reuse it'
  exit 0
}

$probe = "import sys; import frida, mitmproxy, fastapi, uvicorn, httpx, websockets, google.protobuf, Crypto, Cryptodome, jsbeautifier, pydantic, multipart, chardet, certifi, docx, openpyxl, pefile; from mcp.server.fastmcp import FastMCP; sys.exit(0 if int(frida.__version__.split('.')[0]) == 17 else 1)"
& $python @pythonPrefix -c $probe *> $null
if ($LASTEXITCODE -ne 0) {
  if (-not (Test-Path $requirements)) {
    Write-Host '[minihunt] Python dependencies are missing and requirements.txt is absent; skip minihunt'
    exit 1
  }
  Write-Host '[minihunt] Python dependencies (including the frida package) are missing or too old.'
  Write-Host '[minihunt] installing minihunt/requirements.txt with pip (requires network) ...'
  $pipOutput = & $python @pythonPrefix -m pip install --disable-pip-version-check -q -r $requirements 2>&1
  $pipCode = $LASTEXITCODE
  if ($pipCode -ne 0) {
    Write-Host '[minihunt] pip install failed; skipping minihunt. Last output:'
    $pipOutput | Select-Object -Last 8 | ForEach-Object { Write-Host "  $_" }
    exit 1
  }
  & $python @pythonPrefix -c $probe *> $null
  if ($LASTEXITCODE -ne 0) {
    Write-Host '[minihunt] dependencies are still incomplete after pip install; skip minihunt'
    exit 1
  }
}

New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$stdoutLog = Join-Path $logDir 'minihunt.out.log'
$stderrLog = Join-Path $logDir 'minihunt.err.log'
$startArgs = @()
$startArgs += $pythonPrefix
$startArgs += 'mcp_server.py'
try {
  $proc = Start-Process -FilePath $python -ArgumentList $startArgs -WorkingDirectory $BaseDir -WindowStyle Hidden -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru
} catch {
  Write-Host "[minihunt] failed to start mcp_server.py: $($_.Exception.Message)"
  exit 1
}

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
  if (Get-NetTCPConnection -LocalPort 8801 -State Listen -ErrorAction SilentlyContinue) {
    $ready = $true
    break
  }
  if ($proc -and $proc.HasExited) { break }
  Start-Sleep -Milliseconds 500
}
if ($ready) {
  Write-Host "[minihunt] MCP Server started on port 8801 (pid $($proc.Id))."
  exit 0
}
Write-Host "[minihunt] MCP did not start listening on port 8801. Logs: $stdoutLog ; $stderrLog"
if (Test-Path $stderrLog) {
  Get-Content $stderrLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 8 | ForEach-Object { Write-Host "  $_" }
}
exit 1
