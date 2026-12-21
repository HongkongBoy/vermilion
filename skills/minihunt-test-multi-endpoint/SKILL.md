---
name: minihunt-test-multi-endpoint
description: 多端攻击链与鉴权不一致：多端鉴权差异、client-type信任滥用、版本降级、token横用。
mcps: minihunt
---

# 多端攻击链与鉴权不一致

小程序常与 Web/APP 共享后端但各端鉴权强度不同。测试完小程序单点后，执行本多端攻击链方法论。

【多端鉴权不一致（最高 ROI）】
1. 从反编译源码与 mcp__minihunt__get_http_captures 列出小程序调用的 API 清单
2. 对每个 API 回答：同一接口在 Web 端是否存在？鉴权是否一致？
- 小程序带 token 调用 200，Web 端同接口无鉴权直调也 200 = 鉴权只在一端生效
- 用 mcp__minihunt__http_request 分别以「无 token / 伪造 token / 小程序 token」三态调用，对比响应

【client-type 信任滥用】
1. mcp__minihunt__read_decompiled_file + mcp__minihunt__get_http_captures 找客户端身份标识参数：platform、clientType、device、from、source、channel、version、apiVersion
2. mcp__minihunt__http_request 篡改：platform:"miniprogram" → platform:"admin"、version:"2.1.0" → "1.0.0"（服务端若按此字段分支授权/走旧逻辑即中招）

【版本降级攻击】
- 现版本接口有鉴权 → 试 /api/v1/、/api/v2/ 旧版本、无版本前缀的遗留路径、X-API-Version 头降版本
- 旧版本常停在「无鉴权/弱鉴权」时代，源码里出现过的 v1 路径全部实测

【Token 横用（跨端复用）】
- mcp__minihunt__get_credentials 取小程序 token → 当作 Web 端 Authorization/Cookie 调 Web 接口：同权限=共享会话（一端泄露全端沦陷）；Web 端权限更大=升级链

【API 镜像】
- 小程序发现隐藏接口 /api/mp/internal/config → 镜像路径试 /api/web/internal/config、/api/internal/config（同后端不同前缀常同漏洞）

【升级链示例】小程序源码硬编码 admin API key → Web 管理端接管；小程序接口响应泄露 userId/token → Web IDOR。
发现即 report_finding(type=vuln)，注明「多端不一致」类型与两端证据对比。
