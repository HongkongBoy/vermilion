# Godzilla MCP（随包附带）

本目录是 vermilion Windows 发布包内置的 Godzilla 4.01 MCP 组件，**不需要另行下载或配置**。

- `godzilla_4.01-mcp-v2.jar`：Godzilla（含 MCP 类）；也可用 `java -jar` 启动图形界面。
- `GodzillaMcpHeadless.*`：无界面启动 MCP 的入口。
- `GodzillaMcpPrepare.*`：首次运行时启用 MCP、同步端口，并生成**每台机器独立**的随机 token。
- `data.template.db`：只含表结构的干净模板库；不含任何个人配置、Shell 或 token。
- `ensure-godzilla.ps1`：`启动.bat` 调用的自动准备/启动脚本，**只检测 Java，不安装 Java**。
- `godzilla-gui.bat`：打开 Godzilla 图形界面，用于添加/管理 Shell。

## 使用

1. 安装 Java 8 或更新版本，并确保 `java` 在 PATH 中。
2. 双击发布包的 `启动.bat`。脚本会自动：
   - 首次把 `data.template.db` 复制为 `data.db`；
   - 生成随机 token 写入 `data.db` 与 `mcp.token`（已有 `data.db` 的 token 保留）；
   - 在 9527 端口启动 `GodzillaMcpHeadless`；
   - 通过环境变量把 token 交给 vermilion，应用启动时自动注册 MCP 服务器。
3. MCP 只管理 `data.db` 里**已经保存的 Shell**，可用工具为：
   `shell_list`、`shell_connect`、`command_exec`、`file_list`、`file_read`、`file_write`、`file_delete`、`file_rename`、`file_mkdir`、`basic_info`、`os_info`、`sql_exec`、`plugin_list`。
   **没有** `shell_add` / `shell_create` / `shell_test`。
4. 添加 Shell：双击 `godzilla-gui.bat`，在 Godzilla 界面填写目标并保存；新的 Shell 会出现在 MCP 的 `shell_list` 中。

## 注意

- `data.db` 包含 Shell 凭据，`mcp.token` 是 MCP 访问令牌，`logs/` 可能包含运行信息；都不要放进公开包或分享。
- 每个新安装生成的 token 都不同；发布包本身不含 token。
- MCP 使用 token 鉴权，但监听所有网卡的 9527 端口；请不要在不可信网络中暴露该端口。
- 已有 `data.db` 中的 token 会被保留，避免破坏已有部署；如果要轮换 token，可删除 `data.db` 与 `mcp.token` 后重新运行 `启动.bat`（会丢失已保存的 Shell）。
