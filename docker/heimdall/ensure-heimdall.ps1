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
      # 只绑 127.0.0.1：外部只能经 vermilion 的 JWT BFF 访问；不加 NET_ADMIN/tun（VPN 功能暂不可用）。
      docker run -d --name $container --restart unless-stopped `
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
