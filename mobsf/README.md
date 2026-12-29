# MobSF 自动部署

`ensure-mobsf.ps1` 由 `启动.bat` 调用，负责用 Docker 准备软件安全审计所需的 MobSF：

- 已有名为 `mobsf` 的容器：复用；未运行时启动；读取容器的 `MOBSF_API_KEY` 与端口映射。
- 没有容器：使用 `opensecurity/mobile-security-framework-mobsf:latest`，以随机 API Key 创建
  `127.0.0.1:8100 -> 8000`（端口被占用时自动尝试后续端口）、`--restart unless-stopped` 的容器。
- 把实际 API Key 写入 `api.key`、地址写入 `url.txt`。`启动.bat` 通过环境变量传入应用，
  应用启动时自动写入 `settings`（`mobsf.url`、`mobsf.api_key`、`mobsf.enabled=true`）。

首次运行需要联网拉取镜像（较大，可能数分钟）。`api.key`、`url.txt` 是本机运行文件，不要提交或打进公开包。

如果已有 `mobsf` 容器但缺少 `MOBSF_API_KEY` 环境变量，脚本无法自动获得 Key，会给出提示；可执行
`docker rm -f mobsf` 后重新运行 `启动.bat`（会丢失容器内已有扫描记录）。
