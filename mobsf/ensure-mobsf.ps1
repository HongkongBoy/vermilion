# ensure-mobsf.ps1 — 用 Docker 自动准备 MobSF（软件安全审计）并输出连接信息。
# 行为：
#   - 已存在名为 mobsf 的容器：复用（必要时启动），读取容器的 MOBSF_API_KEY 与端口映射；
#   - 不存在：拉取/使用 opensecurity/mobile-security-framework-mobsf:latest，
#     用随机 API Key 创建并启动容器（127.0.0.1:8100 -> 8000）；
#   - 把实际 API Key 写入 api.key、地址写入 url.txt，供 启动.bat 传给 vermilion；
#     vermilion 启动时会把地址/Key/启用状态写入 settings，无需手动填表。
# 只依赖 Docker；不要求本机安装 Python。
param(
  [string]$ContainerName = 'mobsf',
  [int]$Port = 8100,
  [string]$Image = 'opensecurity/mobile-security-framework-mobsf:latest',
  [string]$BaseDir = (Join-Path $PSScriptRoot '')
)
$ErrorActionPreference = 'Continue'
$BaseDir = [IO.Path]::GetFullPath($BaseDir)
$keyFile = Join-Path $BaseDir 'api.key'
$urlFile = Join-Path $BaseDir 'url.txt'
New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null

function Test-Docker([string]$Container) {
  & docker info *> $null
  return ($LASTEXITCODE -eq 0)
}
if (-not (Test-Docker)) {
  Write-Host '[mobsf] Docker is not available; skip MobSF'
  exit 1
}

function Save-Result([string]$Key, [string]$Url) {
  Set-Content -Path $keyFile -Value $Key -Encoding ascii -NoNewline
  Set-Content -Path $urlFile -Value $Url -Encoding ascii -NoNewline
}

function Get-ContainerEnv([string]$Name, [string]$EnvName) {
  $lines = @(& docker inspect $Name --format '{{range .Config.Env}}{{println .}}{{end}}' 2>$null)
  foreach ($line in $lines) {
    if ($line -like "$EnvName=*") {
      return ($line.Substring($EnvName.Length + 1)).Trim()
    }
  }
  return ''
}

function Get-LocalUrl([string]$Name) {
  $raw = & docker inspect $Name --format '{{json .NetworkSettings.Ports}}' 2>$null
  if ($LASTEXITCODE -ne 0 -or -not $raw) { return '' }
  try {
    $ports = ($raw | ConvertFrom-Json)
    $binds = $ports.'8000/tcp'
    if ($binds -and $binds.Count -gt 0) {
      $bind = $binds | Select-Object -First 1
      $hostPort = [string]$bind.HostPort
      if ($hostPort -match '^\d+$') { return "http://127.0.0.1:$hostPort" }
    }
  } catch { }
  return ''
}

$inspectName = & docker inspect $ContainerName --format '{{.Name}}' 2>$null
$exists = ($LASTEXITCODE -eq 0 -and $inspectName)

if ($exists) {
  $key = Get-ContainerEnv -Name $ContainerName -EnvName 'MOBSF_API_KEY'
  $url = Get-LocalUrl -Name $ContainerName
  if (-not $key) {
    Write-Host "[mobsf] existing container '$ContainerName' has no MOBSF_API_KEY; cannot auto-configure it."
    Write-Host "[mobsf] remove that container (or recreate it with MOBSF_API_KEY) and run 启动.bat again."
    exit 1
  }
  if (-not $url) {
    Write-Host "[mobsf] existing container '$ContainerName' has no published port 8000/tcp; cannot determine URL."
    exit 1
  }
  $status = (& docker inspect $ContainerName --format '{{.State.Status}}' 2>$null | Select-Object -First 1)
  if ($status -ne 'running') {
    Write-Host "[mobsf] starting existing container '$ContainerName' ..."
    & docker start $ContainerName *> $null
    if ($LASTEXITCODE -ne 0) {
      Write-Host "[mobsf] failed to start container '$ContainerName'; skip MobSF"
      exit 1
    }
  } else {
    Write-Host "[mobsf] reusing running container '$ContainerName' at $url"
  }
  Save-Result -Key $key -Url $url
  exit 0
}

# No existing container: use an existing key file (if any), otherwise generate one.
$key = ''
if (Test-Path $keyFile) {
  try { $key = ((Get-Content $keyFile -Raw -Encoding UTF8) -replace '\s', '').Trim() } catch { $key = '' }
}
if (-not $key) {
  $key = [guid]::NewGuid().ToString('N')
}

# Pick a free host port if the preferred one is already in use.
$selectedPort = 0
for ($p = $Port; $p -lt ($Port + 11); $p++) {
  $busy = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $busy) { $selectedPort = $p; break }
}
if ($selectedPort -eq 0) {
  Write-Host "[mobsf] no free local port in $Port..$($Port + 10); skip MobSF"
  exit 1
}

$localImage = & docker image inspect $Image *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "[mobsf] pulling $Image (first run may take several minutes) ..."
  & docker pull $Image
  if ($LASTEXITCODE -ne 0) {
    Write-Host '[mobsf] failed to pull MobSF image; skip MobSF'
    exit 1
  }
}

Write-Host "[mobsf] creating container '$ContainerName' on 127.0.0.1:$selectedPort ..."
$runArgs = @('run', '-d', '--name', $ContainerName, '--restart', 'unless-stopped',
             '-p', "127.0.0.1:${selectedPort}:8000", '-e', "MOBSF_API_KEY=$key", $Image)
& docker @runArgs *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "[mobsf] failed to create container '$ContainerName' (port or image issue); skip MobSF"
  exit 1
}
$url = "http://127.0.0.1:$selectedPort"
Save-Result -Key $key -Url $url
Write-Host "[mobsf] container started at $url (first startup may take 30-60 seconds)."
exit 0
