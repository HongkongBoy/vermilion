# OWASP ZAP MCP 镜像

`docker/zap` 目录是 vermilion 的 `OWASP ZAP` MCP 预置所使用的容器镜像定义（不再是 /opt/zap 本地进程）：

- 基于 `ghcr.io/zaproxy/zaproxy:2.17.0`，构建时安装 `mcp` addon
- 监听 8282（`mcp.port`），认证 `Bearer` = `VERMILION_MCP_SECRET_ZAP_KEY`
- 由 `zap/ensure-zap.ps1`（启动脚本自动调用）首次构建并 `docker run --name vermilion-zap` 启动

手动构建：`docker build -t vermilion-zap:2.17.0 docker/zap`
