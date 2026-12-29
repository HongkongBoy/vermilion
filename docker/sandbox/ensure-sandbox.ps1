# ensure-sandbox.ps1 — Windows 版「蜜罐识别与规避」沙箱部署脚本（Docker Desktop）。
# 做四件事：
#   1) 没有 TLS/令牌材料就用 ensure-sandbox-tls.ps1 生成
#   2) 确保 Docker 网络 vermilion_control（172.30.0.0/24）存在
#   3) 确保 sandbox-egress / sandbox-supervisor 容器在运行（不在就创建）
#   4) 写 sandbox\vermilion.args 给 启动.bat：启动 vermilion 时带上这些 flags 才接上沙箱
# 说明：必须 Docker Desktop 的 Linux 容器引擎 + docker CLI。失败只打印提示，不阻塞主程序。
param([string]$SandboxDir = $PSScriptRoot)
$ErrorActionPreference = 'Continue'
try {
  $sb = $SandboxDir
  if (-not $sb) { $sb = Split-Path -Parent $MyInvocation.MyCommand.Path }
  $root = Split-Path -Parent $sb
  $netName = 'vermilion_control'
  $egressName = 'sandbox-egress'
  $supervisorName = 'sandbox-supervisor'
  $imgTag = 'vermilion-sandbox:1.0.6'

  # 0) docker 可用？
  docker version --format '{{.Server.Version}}' *> $null
  if ($LASTEXITCODE -ne 0) { Write-Host '  [skip] Docker 未运行，蜜罐识别与规避沙箱不可用'; exit 0 }

  # 2) control 网络
  $netExists = (docker network ls --format '{{.Name}}' | Select-String -SimpleMatch $netName)
  if (-not $netExists) {
    docker network create --driver bridge --subnet 172.30.0.0/24 --gateway 172.30.0.1 $netName *> $null
  }

  # 2.5) 沙箱镜像（不存在则自动构建：docker/sandbox/Dockerfile + vermilion-linux-amd64）
  $imgExists = (docker images --format '{{.Repository}}:{{.Tag}}' | Select-String -SimpleMatch $imgTag)
  if (-not $imgExists) {
    $buildDir = Join-Path $root 'docker\sandbox'
    if (Test-Path (Join-Path $buildDir 'Dockerfile')) {
      Write-Host "  [..] 构建沙箱镜像 $imgTag（首次要拉 python-slim / docker-cli，较慢）..."
      & docker build -t $imgTag $buildDir *> $null
    } else {
      Write-Host "  [warn] 缺少 $buildDir\Dockerfile，无法构建沙箱镜像，跳过沙箱"
      exit 0
    }
    $imgExists = (docker images --format '{{.Repository}}:{{.Tag}}' | Select-String -SimpleMatch $imgTag)
    if (-not $imgExists) { Write-Host "  [warn] 沙箱镜像构建失败，跳过沙箱"; exit 0 }
  }

  # 2.6) TLS 材料（镜像已就绪：本机没有 openssl 时使用镜像内的 openssl 生成）
  if (-not (Test-Path (Join-Path $sb 'certs\policy-server.crt'))) {
    Write-Host '  [..] 生成沙箱 TLS 材料...'
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $sb 'ensure-sandbox-tls.ps1') -BaseDir $sb -Image $imgTag
  }
  if (-not (Test-Path (Join-Path $sb 'certs\policy-server.crt'))) { Write-Host '  [warn] 沙箱 TLS 材料缺失，跳过沙箱'; exit 0 }

  # 3) egress 容器（172.30.0.2）
  $egRun = (docker ps --filter "name=$egressName" --format '{{.Names}}' | Select-String -SimpleMatch $egressName)
  if ($egRun) {
    $egImg = (docker inspect --format '{{.Config.Image}}' $egressName 2>$null)
    if ($egImg -ne $imgTag) {
      Write-Host "  [..] sandbox-egress 镜像 $egImg 不是 $imgTag，重建容器"
      $egRun = $null
    }
    if ($egRun) {
      try {
        $egMounts = docker inspect --format '{{json .Mounts}}' $egressName 2>$null | ConvertFrom-Json
        $egSrc = ($egMounts | Where-Object { $_.Destination -eq '/run/artex/sandbox' } | Select-Object -First 1).Source
        if ($egSrc) {
          $egSrcNorm = [IO.Path]::GetFullPath($egSrc).TrimEnd('\').ToLowerInvariant()
          $sbNorm = [IO.Path]::GetFullPath($sb).TrimEnd('\').ToLowerInvariant()
          if ($egSrcNorm -ne $sbNorm) {
            Write-Host "  [..] sandbox-egress 挂载目录已变化，重建容器"
            $egRun = $null
          }
        }
      } catch { }
    }
  }
  if (-not $egRun) {
    docker rm -f $egressName *> $null
    $egArgs = @(
      'run','-d','--restart','unless-stopped','--name',$egressName,'--network',$netName,'--ip','172.30.0.2',
      '--add-host','artex:host-gateway','-p','127.0.0.1:8795:8795','-p','127.0.0.1:8793:8793',
      '-v',"${sb}:/run/artex/sandbox:ro",'--label','io.artex.component=sandbox-egress',
      '--label','io.artex.supervisor=vermilion-supervisor','--entrypoint','/app/artex',$imgTag,
      '-sandbox-egress-proxy','-sandbox-egress-addr','0.0.0.0:8792','-sandbox-egress-socks-addr','0.0.0.0:8796',
      '-sandbox-egress-admin-addr','172.30.0.2:8793','-sandbox-egress-upstream-addr','172.30.0.2:8795',
      '-sandbox-egress-policy-url','https://artex:8794/api/internal/sandbox-egress',
      '-sandbox-egress-traffic-proxy-url','http://artex:8788',
      '-sandbox-egress-policy-token-file','/run/artex/sandbox/secrets/policy.token',
      '-sandbox-egress-protected-cidrs','172.30.0.0/24,127.0.0.0/8,169.254.0.0/16,172.28.0.0/16',
      '-sandbox-egress-admin-token-file','/run/artex/sandbox/secrets/egress-admin.token',
      '-sandbox-egress-admin-server-tls-cert','/run/artex/sandbox/certs/egress-admin-server.crt',
      '-sandbox-egress-admin-server-tls-key','/run/artex/sandbox/certs/egress-admin-server.key',
      '-sandbox-egress-admin-server-tls-client-ca','/run/artex/sandbox/certs/egress-admin-client-ca.crt',
      '-sandbox-egress-policy-tls-ca','/run/artex/sandbox/certs/policy-ca.crt',
      '-sandbox-egress-policy-tls-cert','/run/artex/sandbox/certs/egress-policy-client.crt',
      '-sandbox-egress-policy-tls-key','/run/artex/sandbox/certs/egress-policy-client.key',
      '-sandbox-egress-policy-tls-server-name','artex',
      '-sandbox-egress-runner-public-key','/run/artex/sandbox/shared/runner.pub'
    )
    & docker @egArgs *> $null
    Write-Host '  [..] sandbox-egress 已创建'
  }

  # 4) supervisor 容器（172.30.0.4，需要 docker.sock；宿主路径映射到 Docker Desktop VM 路径）
  $supRun = (docker ps --filter "name=$supervisorName" --format '{{.Names}}' | Select-String -SimpleMatch $supervisorName)
  $imgId = (docker images --no-trunc --format '{{.ID}}' $imgTag | Select-Object -First 1)
  if ($supRun) {
    $supImg = (docker inspect --format '{{.Config.Image}}' $supervisorName 2>$null)
    $supArgsNow = docker inspect --format '{{json .Args}}' $supervisorName 2>$null | ConvertFrom-Json
    $supSandboxImage = $null
    for ($i = 0; $i -lt $supArgsNow.Count - 1; $i++) {
      if ($supArgsNow[$i] -eq '-sandbox-image') { $supSandboxImage = $supArgsNow[$i + 1]; break }
    }
    if ($supImg -ne $imgTag -or $supSandboxImage -ne $imgId) {
      Write-Host "  [..] sandbox-supervisor 的镜像或内置 runner 镜像不是 $imgTag，重建容器"
      $supRun = $null
    }
    if ($supRun) {
      try {
        $supMounts = docker inspect --format '{{json .Mounts}}' $supervisorName 2>$null | ConvertFrom-Json
        $sbSrc = ($supMounts | Where-Object { $_.Destination -eq '/run/artex/sandbox' } | Select-Object -First 1).Source
        $skillsSrc = ($supMounts | Where-Object { $_.Destination -eq '/run/artex/skills' } | Select-Object -First 1).Source
        if ($sbSrc) {
          $sbSrcNorm = [IO.Path]::GetFullPath($sbSrc).TrimEnd('\').ToLowerInvariant()
          $sbNorm = [IO.Path]::GetFullPath($sb).TrimEnd('\').ToLowerInvariant()
          if ($sbSrcNorm -ne $sbNorm) {
            Write-Host "  [..] sandbox-supervisor 的 sandbox 挂载目录已变化，重建容器"
            $supRun = $null
          }
        }
        if ($supRun -and $skillsSrc) {
          $skillsSrcNorm = [IO.Path]::GetFullPath($skillsSrc).TrimEnd('\').ToLowerInvariant()
          $skillsNorm = [IO.Path]::GetFullPath((Join-Path $root 'skills')).TrimEnd('\').ToLowerInvariant()
          if ($skillsSrcNorm -ne $skillsNorm) {
            Write-Host "  [..] sandbox-supervisor 的 skills 挂载目录已变化，重建容器"
            $supRun = $null
          }
        }
      } catch { }
    }
  }
  if (-not $supRun) {
    if (-not $imgId) { Write-Host "  [warn] 镜像 $imgTag 不存在，跳过 supervisor"; exit 0 }
    $drive = $sb.Substring(0,1).ToLower()
    $rest = $sb.Substring(2).Replace('\','/')
    $vmDir = "/run/desktop/mnt/host/$drive$rest"
    docker rm -f $supervisorName *> $null
    $supArgs = @(
      'run','-d','--restart','unless-stopped','--name',$supervisorName,'--network',$netName,'--ip','172.30.0.4',
      '-p','127.0.0.1:8791:8791','-v','/var/run/docker.sock:/var/run/docker.sock',
      '-v',"${sb}:/run/artex/sandbox",'-v',"$root\skills:/run/artex/skills:ro",
      '-e',"VERMILION_SANDBOX_HOST_DIR=$vmDir",'-e','VERMILION_SANDBOX_CONTAINER_DIR=/run/artex/sandbox',
      '--label','io.artex.component=sandbox-supervisor','--label','io.artex.supervisor=vermilion-supervisor',
      '--entrypoint','/app/artex',$imgTag,
      '-sandbox-supervisor','-sandbox-addr','0.0.0.0:8791','-sandbox-instance','vermilion-supervisor',
      '-sandbox-public-key','/run/artex/sandbox/shared/runner.pub','-sandbox-image',$imgId,
      '-sandbox-task-network-pool','172.28.0.0/16','-sandbox-egress-container',$egressName,
      '-sandbox-egress-proxy-url','http://sandbox-egress:8792','-sandbox-egress-socks-proxy-url','socks5h://sandbox-egress:8796',
      '-sandbox-egress-proxy-ca','/run/artex/sandbox/certs/mitmproxy-ca-cert.pem',
      '-sandbox-egress-admin-url','https://sandbox-egress:8793',
      '-sandbox-egress-admin-token-file','/run/artex/sandbox/secrets/egress-admin.token',
      '-sandbox-egress-admin-tls-ca','/run/artex/sandbox/certs/egress-admin-ca.crt',
      '-sandbox-egress-admin-tls-cert','/run/artex/sandbox/certs/supervisor-egress-client.crt',
      '-sandbox-egress-admin-tls-key','/run/artex/sandbox/certs/supervisor-egress-client.key',
      '-sandbox-egress-admin-tls-server-name','sandbox-egress',
      '-sandbox-skills-source','/run/artex/skills','-sandbox-skills-snapshot-root','/run/artex/sandbox/snapshots',
      '-sandbox-cpus','1.0','-sandbox-memory','1g','-sandbox-pids','256',
      '-sandbox-tls-cert','/run/artex/sandbox/certs/supervisor-server.crt',
      '-sandbox-tls-key','/run/artex/sandbox/certs/supervisor-server.key',
      '-sandbox-tls-client-ca','/run/artex/sandbox/certs/supervisor-client-ca.crt'
    )
    & docker @supArgs *> $null
    Write-Host '  [..] sandbox-supervisor 已创建'
  }

  # 5) 写 vermilion 的 sandbox flags（启动.bat 用 set /p 读）
  $argsLine = @(
    '-addr',':8787','-proxy',':8788',
    '-sandbox-egress-upstream-proxy','http://127.0.0.1:8795',
    '-runner-url','https://127.0.0.1:8791',
    '-runner-public-key-out',"`"$sb\shared\runner.pub`"",
    '-runner-tls-ca',"`"$sb\certs\supervisor-ca.crt`"",
    '-runner-tls-cert',"`"$sb\certs\control-plane-client.crt`"",
    '-runner-tls-key',"`"$sb\certs\control-plane-client.key`"",
    '-runner-tls-server-name','sandbox-supervisor',
    '-sandbox-egress-policy-token-file',"`"$sb\secrets\policy.token`"",
    '-sandbox-egress-policy-addr','0.0.0.0:8794',
    '-sandbox-egress-policy-server-tls-cert',"`"$sb\certs\policy-server.crt`"",
    '-sandbox-egress-policy-server-tls-key',"`"$sb\certs\policy-server.key`"",
    '-sandbox-egress-policy-server-tls-client-ca',"`"$sb\certs\policy-client-ca.crt`""
  ) -join ' '
  Set-Content -Path (Join-Path $sb 'vermilion.args') -Value $argsLine -Encoding ascii -NoNewline
  Write-Host '  [OK] 沙箱已就绪（egress 8793/8795, supervisor 8791）'
} catch {
  Write-Host "  [warn] 沙箱确保失败（不影响主程序）: $_"
}
