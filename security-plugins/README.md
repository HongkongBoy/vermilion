# 可选安全 MCP 工具包

本目录包含两个可选的安全 MCP 插件构建上下文，由 vermilion 的「系统 → 设置 → 安全 MCP 工具包」按需构建和启动：

| 项 | Java Chains | MemShellParty |
| --- | --- | --- |
| 能力 | Java 反序列化利用链 payload 生成（Fastjson / Shiro 等） | Java 内存马/探测马生成、class 解析 |
| 容器内端口 | 7801 | 7801（内部 Spring Boot 18080 不发布） |
| 回环发布端口 | `127.0.0.1:17831` | `127.0.0.1:17832` |
| MCP | `http://127.0.0.1:17831/mcp`（streamable HTTP） | `http://127.0.0.1:17832/mcp`（POST JSON-RPC） |
| 调用历史 UI | `http://127.0.0.1:17831/ui/` | `http://127.0.0.1:17832/ui/index.html` |
| 镜像标签 | `vermilion-plugin-java-chains:0.2.1` | `vermilion-plugin-memshell-party:0.1.1` |
| 数据目录 | `/data` → `data/security-plugins/java-chains/data` | `/data` → `data/security-plugins/memshell-party/data` |
| 产物目录 | `/artifacts` → `data/security-plugins/java-chains/artifacts` | 同左（memshell-party） |
| MCP 名称 | `java-chains` | `memshell-party` |
| 默认可见 Agent | `worker` | `worker` |

## 安装与运行方式

1. 在设置页点击「安装并启动」后，如果本地镜像不存在，后端先在宿主机准备依赖（下载、SHA-256 校验、缓存），再执行 `docker build`；**不会在启动 vermilion 或首次运行时自动拉取**。
2. 镜像构建成功后，创建/重建容器：
   - `-p 127.0.0.1:<端口>:7801`
   - `--memory 1g --cpus 1 --pids-limit 128/256`
   - `--cap-drop ALL --security-opt no-new-privileges:true`
   - `--restart unless-stopped`
   - 挂载上面的 `/data` 与 `/artifacts` 持久目录
3. 轮询 `GET http://127.0.0.1:<端口>/healthz` 直到 HTTP 200。
4. 自动创建/刷新 MCP 行并发现工具；首次创建时只授予 `worker` 可见，后续不会覆盖你在 MCP 页的人工调整。
5. 「停止」会停容器并把 MCP 设为停用；「卸载」会删容器、MCP 行并尝试删除镜像，但**不删除** `data/security-plugins` 下的历史与产物。

构建上下文缺失、Docker 不可用或构建失败时，作业会显示错误与日志尾段，不影响核心服务和其他插件。

## 依赖缓存与构建参数

1. **宿主机下载 + 校验**：后端把上游大文件下载到 `data/security-plugins/cache/<id>/`，并校验文件大小与 SHA-256。校验通过的文件会直接复用；缓存损坏时会重新下载。
   - Java Chains：`java-chains-cli-2.0.0-beta7.tar.gz`（189,957,046 字节）与 `OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz`（41,870,390 字节，Temurin 8u514 JRE）
   - MemShellParty：`boot-2.10.0.jar`（75,393,088 字节）
   - 下载地址优先 `gh-proxy.org`，其次 `gh-proxy.com`，最后 GitHub Release 官方 URL；代理只是传输通道，SHA-256 来自上游发布（见 `THIRD_PARTY_NOTICES.md`）。
2. **暂存进构建上下文**：校验后的缓存文件硬链接（跨卷时复制）到 `security-plugins/<id>/.cache/`，由 Dockerfile 的 `COPY` 使用；构建结束后清理暂存，`data/security-plugins/cache` 保留。
3. **基础镜像**：Java Chains 使用本地 `python:3.12-slim-bookworm`（Debian 12，含 ca-certificates/tar），把已校验的 Temurin 8 JRE 压缩包解压到 `/opt/java`，构建时不再安装 OpenJDK 包；MemShellParty 使用 `node:22-alpine` 并安装 `openjdk21-jre-headless`、`ca-certificates`。MemShellParty 设置页通过 `APK_MIRROR=mirrors.tuna.tsinghua.edu.cn` 覆盖 Alpine 包源；两个基础镜像标签在本地已存在，构建时不依赖 Docker Hub 大镜像拉取。
4. **预构建适配器**：Java Chains 的 Go 适配器已按 `linux/amd64` 预编译到 `java-chains/prebuilt/chains-adapter-linux-amd64`，Dockerfile 不再执行 Go 构建，也不再拉取 `golang`/`eclipse-temurin`。重新编译方法见 `java-chains/prebuilt/README.md`。
5. **首次安装**：仍需联网下载约 190MB 的 CLI 与 75MB 的 boot jar；本机实测多连接聚合约 0.5–1MB/s，已下载的缓存不会被再次下载。构建成功后的镜像可反复启停；卸载重装通常无需重新下载依赖。
6. **网络/离线**：如果已有校验通过的缓存文件，构建不需要再访问 GitHub；但 Alpine 包安装仍需访问配置的 apk 源。改变 `server/security_plugins.go` 中的 `Artifacts`（文件名/URL/SHA-256/大小）或 `BuildArgs` 可适配其它网络与版本；升级 jar 时必须同步更新校验值。

## 数据与安全边界

- 容器只绑定 `127.0.0.1`；MCP/插件 UI 本身不带入站鉴权。不要把端口发布到非回环地址。
- 容器以 root 运行（上游插件未声明 USER），但已去掉 capabilities、开启 no-new-privileges，并设置内存/CPU/pids 限额。仍应在已授权的隔离环境使用。
- 工具会生成可直接用于入侵的 payload/内存马。只用于已获授权的测试、红队评估或安全研究。
- MCP 默认仅 `worker` 可见；如要给其他 Agent 开放，请在「系统 → MCP」页面调整可见性。
- 产物与调用历史可能包含密码、payload 和系统信息；`data/security-plugins` 下数据按敏感资料保护。

## 许可与来源

- 插件适配层来自 `Full-Chain-Sentinel-System`（根项目 MIT），原始插件目录/说明见 `java-chains/README.md`、`memshell-party/README.md`、`plugin.json` 与 `THIRD_PARTY_LICENSES/Sentinel-MIT.txt`。
- **Java Chains** 插件 `plugin.json` 标为 `NOASSERTION`；其上游 [vulhub/java-chains](https://github.com/vulhub/java-chains) / CLI 的许可未在来源仓库内提供。当前集成只在操作员显式安装时从上游下载 CLI 构建，不在本仓库内再分发 CLI 二进制；对外分发构建镜像前必须核对上游许可与 JRE/apt 依赖通知。
- **MemShellParty** 插件 `plugin.json` 标为 MIT；构建时从 [ReaJason/MemShellParty](https://github.com/ReaJason/MemShellParty) 的 v2.10.0 Release 下载 boot jar。上游 jar 的许可/再分发条件请另行核对。
- 详见 `THIRD_PARTY_NOTICES.md`。插件目录内没有上游独立的 LICENSE/NOTICE 文件，本清单不代表已经完成完整的第三方合规审计。
