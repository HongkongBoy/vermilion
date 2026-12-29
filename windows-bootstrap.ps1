# windows-bootstrap.ps1 — Windows 首次启动准备：数据库与 config.json
# 由 启动.bat 调用。出错时退出码为 1；不会打印数据库密码。
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $Root

function Out-Info([string]$Message) { Write-Host "[vermilion] $Message" }
function Out-Fail([string]$Message) { Write-Host "[vermilion] $Message" -ForegroundColor Red; exit 1 }
function Test-Docker {
    try {
        $null = & docker version --format '{{.Server.Version}}' 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}
function Test-Tcp([string]$HostName, [int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { return $false }
        $client.EndConnect($ar)
        return $true
    } catch { return $false } finally { $client.Close() }
}

try {
    # 0) 端口 8787 已被占用时不要进入 start.bat 的重试循环
    $listening = $null
    try { $listening = Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue } catch { $listening = $null }
    if ($listening) {
        Out-Fail "端口 8787 已被占用（可能已有另一个 vermilion 正在运行）。请先关闭它，再重新运行 启动.bat。"
    }

    $configPath = Join-Path $Root 'config.json'
    $dsn = [Environment]::GetEnvironmentVariable('VERMILION_PG_DSN')
    $hasDsn = -not [string]::IsNullOrWhiteSpace($dsn)

    if ($hasDsn) {
        Out-Info "使用环境变量 VERMILION_PG_DSN，跳过本地 config.json 检查。"
        exit 0
    }

    if (-not (Test-Path -LiteralPath $configPath)) {
        # ---------- 首次运行：自动准备 PostgreSQL + config.json ----------
        if (-not (Test-Docker)) {
            Out-Fail "未检测到可用的 Docker Desktop。请先启动 Docker；或参考 config.example.json 手动创建 config.json，或设置环境变量 VERMILION_PG_DSN 连接已有 PostgreSQL。"
        }
        $container = 'vermilion-pg'
        $volume = 'vermilion-pg-data'
        $names = @(& docker ps -a --format '{{.Names}}' 2>$null)
        if ($names -contains $container) {
            $running = "$(& docker inspect --format '{{.State.Running}}' $container 2>$null)".Trim()
            if ($running -ne 'true') {
                Out-Info "启动已有 PostgreSQL 容器 $container ..."
                & docker start $container | Out-Null
                if ($LASTEXITCODE -ne 0) { Out-Fail "启动容器 $container 失败，请检查 Docker Desktop。" }
            }
            $envLines = @(& docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' $container 2>$null)
            $dbUser = ''; $dbName = ''; $dbPass = ''
            foreach ($line in $envLines) {
                $p = $line.IndexOf('=')
                if ($p -le 0) { continue }
                $k = $line.Substring(0, $p); $v = $line.Substring($p + 1).Trim()
                if ($k -eq 'POSTGRES_USER') { $dbUser = $v }
                elseif ($k -eq 'POSTGRES_DB') { $dbName = $v }
                elseif ($k -eq 'POSTGRES_PASSWORD') { $dbPass = $v }
            }
            if (-not $dbUser) { $dbUser = 'vermilion' }
            if (-not $dbName) { $dbName = 'vermilion' }
            if (-not $dbPass) { Out-Fail "容器 $container 没有 POSTGRES_PASSWORD 环境变量，无法自动生成 config.json。" }
            $hostPort = 0
            foreach ($line in @(& docker port $container 5432/tcp 2>$null)) {
                if ("$line" -match ':(\d+)\s*$') { $hostPort = [int]$Matches[1]; break }
            }
            if ($hostPort -le 0) { Out-Fail "容器 $container 没有映射 5432 端口，无法自动生成 config.json。" }
        } else {
            $volumes = @(& docker volume ls --format '{{.Name}}' 2>$null)
            if ($volumes -contains $volume) {
                Out-Fail "检测到已有数据卷 $volume 但没有 $container 容器，且 config.json 不存在。为避免随机密码与旧数据不匹配，请恢复原 config.json 或设置 VERMILION_PG_DSN；如确定丢弃旧数据，可手动删除数据卷后重试。"
            }
            $hostPort = 5433
            for ($p = 5433; $p -le 5443; $p++) {
                $busy = $false
                try { $busy = [bool](Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue) } catch { $busy = $false }
                if (-not $busy) { $hostPort = $p; break }
            }
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            $bytes = New-Object byte[] 24
            $rng.GetBytes($bytes)
            $dbPass = ([BitConverter]::ToString($bytes)).Replace('-', '').ToLower()
            $dbUser = 'vermilion'; $dbName = 'vermilion'
            Out-Info "首次运行：创建 PostgreSQL 容器 $container（端口 $hostPort，随机密码，数据卷 $volume）..."
            & docker run -d --name $container -e "POSTGRES_USER=$dbUser" -e "POSTGRES_PASSWORD=$dbPass" -e "POSTGRES_DB=$dbName" -p "${hostPort}:5432" -v "${volume}:/var/lib/postgresql/data" --restart unless-stopped postgres:16-alpine | Out-Null
            if ($LASTEXITCODE -ne 0) {
                try { & docker rm -f $container *> $null } catch { }
                Out-Fail "创建 PostgreSQL 容器失败（可能是无法拉取 postgres:16-alpine 或端口被占用）。请检查后重试。"
            }
        }
        $ready = $false
        for ($i = 0; $i -lt 60; $i++) {
            try {
                & docker exec $container pg_isready -U $dbUser -d $dbName *> $null
                if ($LASTEXITCODE -eq 0) { $ready = $true; break }
            } catch { }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) {
            Out-Info "PostgreSQL 容器尚未就绪，最近日志："
            & docker logs --tail 20 $container 2>&1 | ForEach-Object { Write-Host "  $_" }
            Out-Fail "PostgreSQL 在 60 秒内未就绪。请查看上面的容器日志。"
        }
        $config = [ordered]@{
            _comment = 'Generated by the vermilion Windows launcher: local PostgreSQL connection.'
            database = [ordered]@{ host = '127.0.0.1'; port = $hostPort; user = $dbUser; password = $dbPass; dbname = $dbName; sslmode = 'disable' }
        }
        $json = $config | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($configPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        Out-Info "已生成 config.json：$dbUser@127.0.0.1:$hostPort/$dbName（数据库密码已随机生成，只写入该文件）"
        if (-not (Test-Tcp '127.0.0.1' $hostPort)) { Out-Fail "无法连接 127.0.0.1:$hostPort，请检查 Docker 与防火墙。" }
        exit 0
    }

    # ---------- 已有 config.json：沿用，并尽量把本地 PostgreSQL 容器拉起来 ----------
    Out-Info "检测到 config.json，沿用现有数据库配置。"
    try { $cfg = Get-Content -Raw -Encoding UTF8 -LiteralPath $configPath | ConvertFrom-Json } catch { Out-Fail "config.json 不是有效 JSON：$($_.Exception.Message)" }
    if (-not $cfg.database) { exit 0 }
    if ($cfg.database.dsn) { exit 0 }
    $hostName = [string]$cfg.database.host
    $port = 0
    try { $port = [int]$cfg.database.port } catch { $port = 0 }
    if (-not $hostName -or $port -le 0) { exit 0 }
    if ($hostName -in @('127.0.0.1', 'localhost', '::1') -and (Test-Docker)) {
        $names = @(& docker ps -a --format '{{.Names}}' 2>$null)
        if ($names -contains 'vermilion-pg') {
            $running = "$(& docker inspect --format '{{.State.Running}}' vermilion-pg 2>$null)".Trim()
            if ($running -ne 'true') {
                Out-Info "启动 PostgreSQL 容器 vermilion-pg ..."
                & docker start vermilion-pg | Out-Null
                for ($i = 0; $i -lt 30; $i++) {
                    try {
                        & docker exec vermilion-pg pg_isready -U $cfg.database.user -d $cfg.database.dbname *> $null
                        if ($LASTEXITCODE -eq 0) { break }
                    } catch { }
                    Start-Sleep -Seconds 1
                }
            }
        }
    }
    if (-not (Test-Tcp $hostName $port)) { Out-Fail "无法连接数据库 ${hostName}:$port。请先启动 PostgreSQL（或 Docker Desktop），或修正 config.json / VERMILION_PG_DSN。" }
    exit 0
} catch {
    Out-Fail "启动准备失败：$($_.Exception.Message)"
}
