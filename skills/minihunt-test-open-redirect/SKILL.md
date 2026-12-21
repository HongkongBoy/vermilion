---
name: minihunt-test-open-redirect
description: 开放重定向：redirect/next/callback参数任意跳转、协议相对与@混淆绕过、OAuth钓鱼链。
mcps: minihunt
---

# 开放重定向

对带跳转参数的接口与页面执行本方法论。单跳转本身低危，价值在链式升级（OAuth 盗号/钓鱼）。

【入口识别】
- mcp__minihunt__get_http_captures 找跳转参数：redirect、next、url、return、returnTo、continue、dest、go、forward、target、redir、callback、redirect_uri、success_url、cancel_url、jump
- 典型位：登录后跳转、分享落地页、支付成功/取消页、退出登录、企业网站授权、客服消息链接
- mcp__minihunt__read_decompiled_file 搜 navigateTo/redirectTo/Location/302 相关拼接逻辑

【测试流程】
1. 基础验证：参数值改 https://evil.com 或 //evil.com，看响应 302 Location 或前端 window.location 跳转
2. 绕过表（逐条试）：
- 协议相对：//evil.com（只拦 http:// 前缀白名单时）
- 反斜杠：/\evil.com、/\/evil.com（部分解析器视 \ 为 /）
- @混淆：https://target.com@evil.com（@前被当作用户信息）
- 子域混淆：https://target.com.evil.com；碎片：https://evil.com#.target.com
- 编码：%2F%2Fevil.com、双重编码 %252F、%00 截断 evil.com%00、%09/%20 空白符
- javascript:伪协议（前端跳转位）：javascript:window.location='https://evil.com'
- data:text/html;base64（少数端点支持）
3. 服务端 302 判定：mcp__minihunt__http_request 看响应 Location 头；前端跳转判定：mcp__minihunt__get_page_state 或响应体里的 location/window.location 赋值

【链式升级（价值所在）】
- OAuth/微信授权回调位：redirect_uri 含开放重定向 → 授权 code 转给攻击者 → 盗号（升高危/严重）
- 钓鱼链：可信域名跳转 + 仿登录页 = 有效钓鱼（中危）
- 服务端跟随重定向的入口（文件拉取/回调）→ 升级 SSRF（联动 SSRF skill）

【误报排除】白名单校验拦截所有变体 = 已防护；仅跳转到业务内页面不算；参数仅用于前端路由 hash 不发请求不算。
report_finding(type=vuln, detail=参数+payload+跳转证据+可否链式升级)。
