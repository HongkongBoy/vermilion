# WebFuzz：replayd 本机旁挂

`webfuzz/replayd.exe` 是 **replayd** 的 Windows 单二进制构建，作为 vermilion 的只监听回环地址的旁挂服务运行：

- 原始 HTTP 报文发送/重放（Repeater，字节级保真）
- HTTPS MITM 抓包、本地 CA、WebSocket 隧道
- JS 脚本钩子（onRequest / onResponse / onAssert）
- 历史检索、实时事件流、证据截图与高精度高亮
- HTTP MCP：`POST /mcp`（JSON-RPC 2.0，Bearer 鉴权），当前提供 `replay_request`、`capture_repeater`、`list_flows`、`get_flow`、`render_url`、`render_status`
- 本地工作台 UI：默认白色主题（与 vermilion 主页一致；Settings → 主题可切换深色）；右上角有「返回 vermilion」按钮；请求编辑仅自动保存、不自动发送，请求栏顶部和页脚都有「发送」按钮（也支持 Ctrl/⌘+Enter）

## 来源与许可

- 上游：`Full-Chain-Sentinel-System` 中的 `MITM_Fuzz_Render`（replayd），完整上游说明见同目录 `README.replayd.md`。
- 本地 UI 补丁：`webfuzz/replayd-local-ui.patch`（MIT），修改上游 `web/` 源码；构建前在 `MITM_Fuzz_Render` 根目录应用。
- 本次构建版本：`replayd 2.4.1-sentinel`，Go 1.26.3，Windows amd64，前端已内嵌。
- 二进制 SHA256：`8c9b8a2669f66a04861ab0ca497ed208348ec7f9095ff41eb8ade7b7a7eeed5b`
- 许可证：MIT，见同目录 `LICENSE`；第三方依赖说明见 `THIRD_PARTY_NOTICES.md`。

## vermilion 如何启动

`启动.bat` 调用 `webfuzz/ensure-webfuzz.ps1`：

1. 选两个空闲回环端口（控制台、MITM 代理），数据目录固定为 `<vermilion>/data/replayd`。
2. 复用或生成 `webfuzz/token.txt`，通过子进程环境变量 `REPLAYD_TOKEN` 传给 replayd，不放在命令行里。
3. 启动 `replayd.exe -listen 127.0.0.1:<port> -proxy-listen 127.0.0.1:<proxy> -data-dir <...> -quiet`。
4. 轮询 `/api/health`，确认 `status=ok`、版本与数据目录一致。
5. 把控制台地址和 token 分别写入 `webfuzz/url.txt`、`webfuzz/token.txt`，供 vermilion 的 WebFuzz 状态接口与 MCP 自动注册使用。

运行时文件：

- `data/replayd/replayd.db*`、`data/replayd/blobs/`：抓包历史、请求/响应正文。
- `data/replayd/ca/ca.crt`、`ca/ca.key`：本地 MITM CA（私钥敏感，勿外传）。
- `data/replayd/replayd.out.log`、`replayd.err.log`：旁挂标准输出/错误。
- `webfuzz/token.txt`、`webfuzz/url.txt`：本机集成用的 token 与控制台地址；不要提交或分享。

升级 replayd 时替换 `webfuzz/replayd.exe`；下次运行 `启动.bat` 时，脚本会比较二进制修改时间和当前进程启动时间，自动重启旧实例。`data/replayd` 不会被替换。

> 说明：仓库 `.gitignore` 忽略 `*.exe`，所以 `webfuzz/replayd.exe` 是本地/发布包构建产物，不随 Git 源码提交；当前本地部署已放入该文件。干净检出源码后需按下方构建步骤生成它（或从发布包复制），否则 `启动.bat` 会跳过 WebFuzz。

## 工作台使用要点

- Repeater 中编辑请求只会自动保存当前标签，**不会发送**；发送前右侧响应区保持“尚未发送请求”的空态。
- 发送方式：点击请求栏顶部或页脚的「发送」，或按 `Ctrl+Enter` / `⌘+Enter`。
- 请求行为 origin-form（如 `GET / HTTP/1.1`）时，必须填好上方的协议与目标主机；absolute-form（如 `GET http://host/path HTTP/1.1`）以请求行为准。
- 主题：首次默认白色（与 vermilion 主页背景一致）；Settings → 主题 可切换浅色 / 深色，选择保存在当前浏览器。
- 返回：从 vermilion 的「打开 WebFuzz 工作台」或流量详情进入后，右上角显示「← 返回 vermilion」，点击回到 vermilion 的 WebFuzz 页面。

## 从 vermilion 流量发送

1. 在 vermilion 的「流量」页点开一条流量，详情面板顶部有「发送到 WebFuzz」。
2. 后端读取该流量的原始请求（老数据缺少 Host 时用流量元数据补齐），在 replayd 中创建一个 Repeater 标签（名称形如 `WebFuzz · GET /path HTTP/1.1`）。
3. 浏览器打开新标签并自动登录 replayd，直接定位到该 Repeater 标签；流量的协议、目标主机/端口会一起预填到目标栏。
4. 标签只是放进 Repeater，**不会自动发送**；确认目标后点击「发送」或按 `Ctrl/⌘+Enter`。请求/响应正文与 vermilion 的流量记录相互独立。

## 安全边界

- 只监听 `127.0.0.1`，不向局域网开放；请不要把 `-listen` 改成 `0.0.0.0`。
- token 文件与 `data/replayd` 含敏感信息；它们位于本机应用目录，应限制本机其他用户读取。
- 仅用于已获得授权的测试目标。MITM 代理与回放能力可能改变目标状态，操作前确认范围和备份。
- 取证渲染会按需使用系统 Chrome/Edge；无浏览器时首次渲染可能下载 headless shell，产生联网与磁盘开销。
- replayd 的抓包历史默认长期保留；请在 replayd 页面或数据目录中自行清理敏感记录。

## 构建记录（便于复现）

```powershell
# 在 MITM_Fuzz_Render 的临时副本中执行
git apply <vermilion源码>\webfuzz\replayd-local-ui.patch
cd web
pnpm install --frozen-lockfile --config.confirmModulesPurge=false
pnpm build
cd ..
$env:CGO_ENABLED = "0"
$env:GOTOOLCHAIN = "go1.26.3"   # 或任意 >= 1.26.0 的 Go
go build -tags embedui -trimpath `
  -ldflags "-s -w -X main.version=2.4.1-sentinel -X main.commit=sentinel-2.4.1 -X main.buildTime=2026-12-30T16:15:00Z" `
  -o bin\replayd.exe .\cmd\replayd
```
