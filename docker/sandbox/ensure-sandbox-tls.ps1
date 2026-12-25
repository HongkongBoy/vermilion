# ensure-sandbox-tls.ps1 — Windows 版 sandbox mTLS 材料初始化（对应 ARTEX-Pro scripts/generate-sandbox-tls.sh）。
# 生成：内部 CA、3 张服务端证书（SAN: sandbox-supervisor / sandbox-egress / artex）、3 张客户端证书、
# CA 别名 ×6、egress-admin.token、policy.token。
# 幂等：已有材料且非空就跳过生成。
param(
  [string]$BaseDir = (Join-Path $PSScriptRoot '')
)
$ErrorActionPreference = 'Continue'
$certDir = Join-Path $BaseDir 'certs'
$secretDir = Join-Path $BaseDir 'secrets'
$sharedDir = Join-Path $BaseDir 'shared'
$snapDir = Join-Path $BaseDir 'snapshots'
$openssl = 'D:\Software\OpenSSL-Win64\bin\openssl.exe'
if (-not (Test-Path $openssl)) { $openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source }
if (-not $openssl) { throw '找不到 openssl.exe' }

foreach ($d in @($certDir,$secretDir,$sharedDir,$snapDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

if ((Test-Path (Join-Path $certDir 'internal-ca.crt')) -and (Test-Path (Join-Path $secretDir 'policy.token')) -and
    (Test-Path (Join-Path $certDir 'supervisor-server.crt')) -and (Test-Path (Join-Path $certDir 'policy-server.crt'))) {
  Write-Host '[sandbox-tls] materials already exist, skip'
  exit 0
}

$tmp = Join-Path $env:TEMP ("sandbox-tls-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

try {
  & $openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 `
      -subj '/CN=VERMILION Sandbox Internal CA' `
      -addext 'basicConstraints=critical,CA:TRUE' `
      -addext 'keyUsage=critical,keyCertSign,cRLSign' `
      -keyout (Join-Path $certDir 'internal-ca.key') -out (Join-Path $certDir 'internal-ca.crt') 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'CA generation failed' }

  function New-ServerCert([string]$name, [string]$dnsName) {
    $key = Join-Path $certDir "$name.key"; $csr = Join-Path $tmp "$name.csr"; $crt = Join-Path $certDir "$name.crt"; $ext = Join-Path $tmp "$name.ext"
    & $openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$dnsName" -keyout $key -out $csr 2>$null
    if ($LASTEXITCODE -ne 0) { throw "server csr failed: $name" }
    "basicConstraints=critical,CA:FALSE`nkeyUsage=critical,digitalSignature,keyEncipherment`nsubjectAltName=DNS:$dnsName`nextendedKeyUsage=serverAuth`n" | Set-Content -Path $ext -Encoding ascii -NoNewline
    & $openssl x509 -req -sha256 -days 365 -in $csr -CA (Join-Path $certDir 'internal-ca.crt') -CAkey (Join-Path $certDir 'internal-ca.key') -CAcreateserial -extfile $ext -out $crt 2>$null
    if ($LASTEXITCODE -ne 0) { throw "server cert sign failed: $name" }
  }
  function New-ClientCert([string]$name, [string]$cn) {
    $key = Join-Path $certDir "$name.key"; $csr = Join-Path $tmp "$name.csr"; $crt = Join-Path $certDir "$name.crt"; $ext = Join-Path $tmp "$name.ext"
    & $openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$cn" -keyout $key -out $csr 2>$null
    if ($LASTEXITCODE -ne 0) { throw "client csr failed: $name" }
    "basicConstraints=critical,CA:FALSE`nkeyUsage=critical,digitalSignature`nextendedKeyUsage=clientAuth`n" | Set-Content -Path $ext -Encoding ascii -NoNewline
    & $openssl x509 -req -sha256 -days 365 -in $csr -CA (Join-Path $certDir 'internal-ca.crt') -CAkey (Join-Path $certDir 'internal-ca.key') -CAcreateserial -extfile $ext -out $crt 2>$null
    if ($LASTEXITCODE -ne 0) { throw "client cert sign failed: $name" }
  }

  New-ServerCert 'supervisor-server' 'sandbox-supervisor'
  New-ClientCert 'control-plane-client' 'artex-control-plane'
  New-ServerCert 'egress-admin-server' 'sandbox-egress'
  New-ClientCert 'supervisor-egress-client' 'artex-sandbox-supervisor'
  New-ServerCert 'policy-server' 'artex'
  New-ClientCert 'egress-policy-client' 'artex-sandbox-egress'

  foreach ($alias in @('supervisor-ca','supervisor-client-ca','egress-admin-ca','egress-admin-client-ca','policy-ca','policy-client-ca')) {
    Copy-Item (Join-Path $certDir 'internal-ca.crt') (Join-Path $certDir "$alias.crt") -Force
  }
  $rnd = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
  foreach ($tok in @('egress-admin.token','policy.token')) {
    $b = New-Object byte[] 32; $rnd.GetBytes($b)
    ($b | ForEach-Object { $_.ToString('x2') }) -join '' | Set-Content -Path (Join-Path $secretDir $tok) -Encoding ascii -NoNewline
  }
  # 只清掉临时 csr/ext/srl
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "[sandbox-tls] generated in $BaseDir"
} catch {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  throw
}
