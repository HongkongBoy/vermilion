# 安全 MCP 工具包第三方与许可说明

本目录的插件构建上下文来自 `Full-Chain-Sentinel-System`（下称 Sentinel）的 `plugins/` 目录。Sentinel 根项目使用 MIT 许可；插件适配层的版权/许可文本见 `THIRD_PARTY_LICENSES/Sentinel-MIT.txt`。本说明不构成法律意见，对外分发前应由发布方完成完整审计。

## Java Chains

- 插件适配器与 UI：Sentinel `plugins/java-chains`（Go 适配器、UI 调用历史页），依 Sentinel MIT 许可使用。
- 上游能力：[vulhub/java-chains](https://github.com/vulhub/java-chains) CLI v2.0.0-beta7。vermilion 在操作员安装时由宿主机从上游 Release（经 `gh-proxy.org` / `gh-proxy.com` 或 GitHub 官方）下载 CLI tar 并校验 SHA-256（`ddb3a52e02ca0ca1977724421ca3196b68dba95070f629519e84a6b860085d6f`），随后放入 Docker 构建上下文；本仓库不保存该 CLI 二进制。
- `plugin.json` 的 `license` 字段为 `NOASSERTION`；来源仓库中没有 Java Chains CLI 的 LICENSE/NOTICE，也没有 JRE 依赖的完整通知清单。对外分发镜像前必须自行核对上游许可以及 Temurin 8 JRE 的许可与署名要求。
- 运行时 JRE：[Eclipse Temurin](https://github.com/adoptium/temurin8-binaries) 8u514 JRE（Linux x64），Temurin 二进制按 GPLv2 + Classpath Exception 发布；压缩包 `OpenJDK8U-jre_x64_linux_hotspot_8u514b01.tar.gz`（41,870,390 bytes，sha256 `b3e38dc60261a548fe83d297bf6faf7880f1b84f7d48e5741f3c6f3c3021cd4d`）在操作员安装时由宿主机下载并放入镜像，镜像内的 JRE `legal/` 目录随附其许可文件。

## MemShellParty

- 插件适配器（Node `server.mjs`、UI）与 Dockerfile：Sentinel `plugins/memshell-party`，`plugin.json` 标注 MIT。
- 上游能力：[ReaJason/MemShellParty](https://github.com/ReaJason/MemShellParty) v2.10.0。vermilion 在操作员安装时由宿主机下载 `boot-2.10.0.jar`（75,393,088 bytes，sha256 `e2943af510a4460000c209334fb7a63134210d098faaacfe06793611fce757ce`）并校验后放入构建上下文；本仓库不保存该 jar。
- 运行时基于本机 `node:22-alpine` 和 Alpine `openjdk21-jre-headless`；设置页构建时通过 `APK_MIRROR=mirrors.tuna.tsinghua.edu.cn` 使用清华 Alpine 包源。上游 jar 的许可/再分发条件以 MemShellParty 项目为准。

## 基础镜像与包管理

- Java Chains：`python:3.12-slim-bookworm`（Debian 12，运行基础镜像）并内嵌上述 Temurin 8 JRE；构建时不再安装 OpenJDK apk 包。适配器由本仓库按 Sentinel MIT 源码预编译为 `security-plugins/java-chains/prebuilt/chains-adapter-linux-amd64`，Go 标准库与 `github.com/mark3labs/mcp-go` 等依赖的许可由 Go 工具链/模块缓存提供，分发时请补充相应通知。
- MemShellParty：本机 `node:22-alpine`（Node 22，运行基础镜像）；构建时安装 `openjdk21-jre-headless`、`ca-certificates` 等 Alpine 包。
- 上述基础镜像与 apk 包均有各自许可，不在本仓库内逐个附带许可文本；如果需要再分发镜像，请补充对应通知。

## 使用边界

这些插件用于生成攻击载荷/内存马，只应在获得书面授权的安全测试、红队评估或安全研究环境中使用。未经授权使用可能违法；联网下载、运行容器与生成载荷的行为由操作员自行负责。
