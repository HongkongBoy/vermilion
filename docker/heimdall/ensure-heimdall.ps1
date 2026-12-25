# ensure-heimdall.ps1 — CTF 解题（Heimdall sidecar）确保脚本。
# verdmilion 的 CTF 页（/ctf）经 /api/ctf/* BFF 代理到本机 127.0.0.1:8700 的 Heimdall 控制台。
# 首次会拉 ghcr.io/qiantangcredit/heimdall:latest（约 2.6GB 压缩）。失败只提示，不阻塞主程序。
param([string]$HeimdallDir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
try {
  $dir = $HeimdallDir
  if (-not $dir) { $dir = Split-Path -Parent $MyInvocation.MyCommand.Path }
  $container = 'vermilion-heimdall'
  $img = 'ghcr.io/qiantangcredit/heimdall:latest'
  $volume = 'vermilion-heimdall-data'

  docker version --format '{{.Server.Version}}' *> $null
  if ($LASTEXITCODE -ne 0) { Write-Host '  [skip] Docker 未运行，CTF 解题不可用'; exit 0 }

  $running = (docker ps --filter "name=^/${container}$" --format '{{.Names}}' | Select-String -SimpleMatch $container)
  if (-not $running) {
    $exists = (docker ps -a --filter "name=^/${container}$" --format '{{.Names}}' | Select-String -SimpleMatch $container)
    if ($exists) {
      docker start $container *> $null
      Write-Host '  [..] 启动已有的 vermilion-heimdall 容器'
    } else {
      docker image inspect $img *> $null
      if ($LASTEXITCODE -ne 0) {
        Write-Host '  [..] 拉取 CTF 解题引擎镜像（Heimdall，约 2.6GB，首次较慢）...'
        docker pull $img *> $null
      }
      docker volume create $volume *> $null
      # 容器默认 DNS 是公网（223.5.5.5 等），解析不了内网模型域名（如 aiproxy.*）。把宿主机配置的
      # DNS 服务器传给容器，内网 DNS（10.*）优先。
      $dnsServers = @()
      try { $dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -and $_ -notmatch '^127\.' } | Select-Object -Unique } catch { }
      $dnsServers = @($dnsServers | Sort-Object { if ("$_" -like '10.*') { 0 } else { 1 } })
      $dnsArgs = @(); foreach ($d in $dnsServers) { $dnsArgs += @('--dns', "$d") }
      # 内网模型网关用公司 CA 签的证书：把 extra-ca.pem（根+中间 CA）挂进容器并让 Node 信任。
      $caArgs = @()
      $caFile = Join-Path $dir 'extra-ca.pem'
      if (Test-Path $caFile) { $caArgs = @('-e', 'NODE_EXTRA_CA_CERTS=/opt/heimdall/extra-ca.pem', '-v', "${caFile}:/opt/heimdall/extra-ca.pem:ro") }
      # 只绑 127.0.0.1：外部只能经 vermilion 的 JWT BFF 访问；不加 NET_ADMIN/tun（VPN 功能暂不可用）。
      docker run -d --name $container --restart unless-stopped `
        @dnsArgs `
        @caArgs `
        -p 127.0.0.1:8700:8700 `
        -v "${volume}:/opt/heimdall/data" `
        -e HEIMDALL_AGENT_RUNTIME=local `
        --shm-size 1g `
        $img *> $null
      Write-Host '  [..] vermilion-heimdall 容器已创建'
    }
  }

  $ok = $false
  for ($i = 0; $i -lt 30; $i++) {
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8700/health' -TimeoutSec 3
      if ($r.StatusCode -eq 200) { $ok = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
  }
  if ($ok) { Write-Host '  [OK] CTF 解题引擎已就绪（Heimdall 127.0.0.1:8700 → vermilion /api/ctf）' }
  else { Write-Host '  [warn] CTF 引擎健康检查未通过（可能仍在启动）；CTF 页会显示「引擎未连接」' }
} catch {
  Write-Host "  [warn] CTF 引擎启动失败（不影响主程序）: $_"
}
