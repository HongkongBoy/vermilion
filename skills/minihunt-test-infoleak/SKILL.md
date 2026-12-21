---
name: minihunt-test-infoleak
description: 信息泄露与组件暴露：Actuator/Druid/Nacos/Swagger等暴露面、报错泄露、备份文件、sourcemap。
mcps: minihunt
---

# 信息泄露与国产组件暴露面

对小程序 API 域名与关联资产执行组件暴露面检查（国内后端高频问题）。

【高危路径清单】对 API 域逐个 GET（mcp__minihunt__http_request，无登录态）：
- Spring Boot Actuator：/actuator、/actuator/env、/actuator/heapdump、/actuator/mappings、/actuator/configprops
- Druid 监控：/druid/index.html、/druid/login.html（默认凭据 admin/admin 最多试 2 组常见组合）
- Nacos：/nacos/（默认 nacos/nacos）、/nacos/v1/auth/users?pageNo=1&pageSize=9
- Swagger/Knife4j：/swagger-ui.html、/v2/api-docs、/doc.html、/v3/api-docs
- Eureka：/eureka/apps
- 备份与调试（按命中率优先）：/backup.zip、/www.zip、/web.rar、/{域名}.zip、/backup.sql、/db.sql、/dump.sql、/.git/config、/.git/HEAD、/.svn/entries、/.svn/wc.db、/.env、/.env.bak、/config.php.bak、/phpinfo.php、/test.php、/debug.log、/phpmyadmin/、/adminer.php

【判定】
- Actuator /env 含 spring.datasource.password=*** 时配合 /actuator/heapdump（仅下载后本地检索关键字证明可获取，不深挖）
- Swagger 全量接口列表泄露本身=中危；结合「未授权接口挖掘」skill 测其中敏感接口
- 组件页面能打开但需登录 = 记录为暴露面线索；无需登录可操作 = 漏洞

【报错与响应泄露】
- 故意传畸形参数触发 500，看堆栈泄露（框架/版本/SQL/内网 IP）
- mcp__minihunt__get_http_captures 检查响应头：Server、X-Powered-By、Set-Cookie 缺 HttpOnly

【小程序包内泄露】
- mcp__minihunt__static_scan + mcp__minihunt__scan_sensitive：AppSecret、AK/SK、OSS 凭证、高德/极光等三方 key
- mcp__minihunt__read_decompiled_file 查 .map 文件引用（sourcemap 可还原源码）

每条发现 report_finding(type=vuln)，泄露内容截图脱敏（红线 skill）。
