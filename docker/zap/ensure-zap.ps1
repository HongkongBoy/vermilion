# ensure-zap.ps1 - prepare OWASP ZAP MCP key/config, build image if needed, start container.
$ErrorActionPreference = "SilentlyContinue"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$keyFile = Join-Path $dir "mcp.key"
$propFile = Join-Path $dir "mcp.properties"

if (-not (Test-Path $keyFile)) {
  $b = New-Object byte[] 32
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  $k = [Convert]::ToBase64String($b).TrimEnd('=').Replace('+','-').Replace('/','_')
  [IO.File]::WriteAllText($keyFile, $k + "`n", [Text.Encoding]::ASCII)
}
$key = ([IO.File]::ReadAllText($keyFile)).Trim()
$lines = @(
  'mcp.enabled=true',
  'mcp.port=8282',
  'mcp.securityKeyEnabled=true',
  "mcp.securityKey=$key",
  'mcp.secureOnly=false'
)
[IO.File]::WriteAllLines($propFile, $lines, (New-Object System.Text.UTF8Encoding($false)))

$names = & docker ps --filter "name=vermilion-zap" --format "{{.Names}}" 2>$null
if ($names -match 'vermilion-zap') {
  $sameMount = $true
  try {
    $mounts = docker inspect --format '{{json .Mounts}}' vermilion-zap 2>$null | ConvertFrom-Json
    $src = ($mounts | Where-Object { $_.Destination -eq '/zap/mcp.properties' } | Select-Object -First 1).Source
    if ($src) { $sameMount = ([IO.Path]::GetFullPath($src) -ieq [IO.Path]::GetFullPath($propFile)) }
  } catch { $sameMount = $true }
  if ($sameMount) { Write-Host "  [OK] OWASP ZAP MCP container running (8282)"; exit 0 }
  Write-Host "  [..] OWASP ZAP config path changed, recreating container ..."
  & docker rm -f vermilion-zap *> $null
}

& docker image inspect vermilion-zap:2.17.0 *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "  [..] building OWASP ZAP image (pulls ghcr.io/zaproxy/zaproxy:2.17.0, may take a while)..."
  $dockerDir = Join-Path (Split-Path -Parent $dir) "docker\zap"
  & docker build -t vermilion-zap:2.17.0 $dockerDir | Out-Null
}
& docker rm -f vermilion-zap *> $null
& docker run -d --name vermilion-zap -p 127.0.0.1:8282:18282 -v "${propFile}:/zap/mcp.properties:ro" vermilion-zap:2.17.0 | Out-Null
if ($LASTEXITCODE -eq 0) { Write-Host "  [OK] OWASP ZAP MCP started (8282)" } else { Write-Host "  [!!] OWASP ZAP container failed to start (optional)" }
