# ensure-sandbox-tls.ps1 — Windows 版沙箱 mTLS 材料初始化。
# 生成：内部 CA、3 张服务端证书（SAN: sandbox-supervisor / sandbox-egress / artex）、3 张客户端证书、
# CA 别名、egress-admin.token、policy.token。
# 幂等：已有材料且非空就跳过生成。
# OpenSSL：优先使用本机 openssl.exe；本机没有时使用沙箱镜像内的 openssl（-Image 指定镜像）。
param(
  [string]$BaseDir = (Join-Path $PSScriptRoot ''),
  [string]$Image = '',
  [switch]$ForceDocker
)
$ErrorActionPreference = 'Continue'
$BaseDir = [IO.Path]::GetFullPath($BaseDir)
$certDir = Join-Path $BaseDir 'certs'
$secretDir = Join-Path $BaseDir 'secrets'
$sharedDir = Join-Path $BaseDir 'shared'
$snapDir = Join-Path $BaseDir 'snapshots'

foreach ($d in @($certDir,$secretDir,$sharedDir,$snapDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

if ((Test-Path (Join-Path $certDir 'internal-ca.crt')) -and (Test-Path (Join-Path $secretDir 'policy.token')) -and
    (Test-Path (Join-Path $certDir 'supervisor-server.crt')) -and (Test-Path (Join-Path $certDir 'policy-server.crt'))) {
  Write-Host '[sandbox-tls] materials already exist, skip'
  exit 0
}

$localOpenSSL = $null
if (Test-Path 'D:\Software\OpenSSL-Win64\bin\openssl.exe') {
  $localOpenSSL = 'D:\Software\OpenSSL-Win64\bin\openssl.exe'
} else {
  $cmd = Get-Command openssl -ErrorAction SilentlyContinue
  if ($cmd) { $localOpenSSL = $cmd.Source }
}
$useDocker = ($ForceDocker -or -not $localOpenSSL)
if ($useDocker) {
  if (-not $Image) { throw '找不到本机 openssl.exe，且未指定可用的沙箱镜像（-Image）' }
  & docker image inspect $Image *> $null
  if ($LASTEXITCODE -ne 0) { throw "找不到本机 openssl.exe，且 Docker 镜像 $Image 不存在" }
}

$tmp = Join-Path $BaseDir ('.tls-tmp-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$scriptPath = $null

try {
  if ($useDocker) {
    $tmpName = Split-Path -Leaf $tmp
    $sh = @'
set -eu
cd /work
tmpdir="__TMP__"
openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 \
    -subj '/CN=VERMILION Sandbox Internal CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout certs/internal-ca.key -out certs/internal-ca.crt
new_server() {
  name="$1"; dns="$2"
  openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$dns" -keyout "certs/$name.key" -out "$tmpdir/$name.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$dns" > "$tmpdir/$name.ext"
  openssl x509 -req -sha256 -days 365 -in "$tmpdir/$name.csr" -CA certs/internal-ca.crt -CAkey certs/internal-ca.key -CAcreateserial -extfile "$tmpdir/$name.ext" -out "certs/$name.crt"
}
new_client() {
  name="$1"; cn="$2"
  openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$cn" -keyout "certs/$name.key" -out "$tmpdir/$name.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$tmpdir/$name.ext"
  openssl x509 -req -sha256 -days 365 -in "$tmpdir/$name.csr" -CA certs/internal-ca.crt -CAkey certs/internal-ca.key -CAcreateserial -extfile "$tmpdir/$name.ext" -out "certs/$name.crt"
}
new_server supervisor-server sandbox-supervisor
new_client control-plane-client artex-control-plane
new_server egress-admin-server sandbox-egress
new_client supervisor-egress-client artex-sandbox-supervisor
new_server policy-server artex
new_client egress-policy-client artex-sandbox-egress
'@
    $sh = ($sh -replace "`r`n", "`n").Replace('__TMP__', $tmpName)
    $scriptPath = Join-Path $BaseDir ('.tls-gen-' + [guid]::NewGuid().ToString('N') + '.sh')
    [IO.File]::WriteAllText($scriptPath, $sh, (New-Object System.Text.UTF8Encoding($false)))
    $scriptLeaf = Split-Path -Leaf $scriptPath
    & docker run --rm --entrypoint sh -v "${BaseDir}:/work" -w /work $Image "/work/$scriptLeaf"
    if ($LASTEXITCODE -ne 0) { throw 'Docker openssl 生成证书失败' }
  } else {
    & $localOpenSSL req -x509 -newkey rsa:3072 -nodes -sha256 -days 365 `
        -subj '/CN=VERMILION Sandbox Internal CA' `
        -addext 'basicConstraints=critical,CA:TRUE' `
        -addext 'keyUsage=critical,keyCertSign,cRLSign' `
        -keyout (Join-Path $certDir 'internal-ca.key') -out (Join-Path $certDir 'internal-ca.crt') 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'CA generation failed' }

    function New-ServerCert([string]$name, [string]$dnsName) {
      $key = Join-Path $certDir "$name.key"; $csr = Join-Path $tmp "$name.csr"; $crt = Join-Path $certDir "$name.crt"; $ext = Join-Path $tmp "$name.ext"
      & $localOpenSSL req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$dnsName" -keyout $key -out $csr 2>$null
      if ($LASTEXITCODE -ne 0) { throw "server csr failed: $name" }
      "basicConstraints=critical,CA:FALSE`nkeyUsage=critical,digitalSignature,keyEncipherment`nsubjectAltName=DNS:$dnsName`nextendedKeyUsage=serverAuth`n" | Set-Content -Path $ext -Encoding ascii -NoNewline
      & $localOpenSSL x509 -req -sha256 -days 365 -in $csr -CA (Join-Path $certDir 'internal-ca.crt') -CAkey (Join-Path $certDir 'internal-ca.key') -CAcreateserial -extfile $ext -out $crt 2>$null
      if ($LASTEXITCODE -ne 0) { throw "server cert sign failed: $name" }
    }
    function New-ClientCert([string]$name, [string]$cn) {
      $key = Join-Path $certDir "$name.key"; $csr = Join-Path $tmp "$name.csr"; $crt = Join-Path $certDir "$name.crt"; $ext = Join-Path $tmp "$name.ext"
      & $localOpenSSL req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$cn" -keyout $key -out $csr 2>$null
      if ($LASTEXITCODE -ne 0) { throw "client csr failed: $name" }
      "basicConstraints=critical,CA:FALSE`nkeyUsage=critical,digitalSignature`nextendedKeyUsage=clientAuth`n" | Set-Content -Path $ext -Encoding ascii -NoNewline
      & $localOpenSSL x509 -req -sha256 -days 365 -in $csr -CA (Join-Path $certDir 'internal-ca.crt') -CAkey (Join-Path $certDir 'internal-ca.key') -CAcreateserial -extfile $ext -out $crt 2>$null
      if ($LASTEXITCODE -ne 0) { throw "client cert sign failed: $name" }
    }
    New-ServerCert 'supervisor-server' 'sandbox-supervisor'
    New-ClientCert 'control-plane-client' 'artex-control-plane'
    New-ServerCert 'egress-admin-server' 'sandbox-egress'
    New-ClientCert 'supervisor-egress-client' 'artex-sandbox-supervisor'
    New-ServerCert 'policy-server' 'artex'
    New-ClientCert 'egress-policy-client' 'artex-sandbox-egress'
  }
  if (-not (Test-Path (Join-Path $certDir 'policy-server.crt'))) { throw '证书生成后未找到 policy-server.crt' }
  foreach ($alias in @('supervisor-ca','supervisor-client-ca','egress-admin-ca','egress-admin-client-ca','policy-ca','policy-client-ca')) {
    Copy-Item (Join-Path $certDir 'internal-ca.crt') (Join-Path $certDir "$alias.crt") -Force
  }
  $rnd = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
  foreach ($tok in @('egress-admin.token','policy.token')) {
    $b = New-Object byte[] 32; $rnd.GetBytes($b)
    ($b | ForEach-Object { $_.ToString('x2') }) -join '' | Set-Content -Path (Join-Path $secretDir $tok) -Encoding ascii -NoNewline
  }
  Write-Host "[sandbox-tls] generated in $BaseDir"
} finally {
  Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
  if ($scriptPath) { Remove-Item $scriptPath -Force -ErrorAction SilentlyContinue }
}
