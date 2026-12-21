---
name: minihunt-test-frontend-auth
description: 前端鉴权与状态篡改：识别前端控制的权限/业务限制，篡改逻辑层状态并协议层验证。
mcps: minihunt
---

# 前端鉴权与状态篡改

遇到 VIP 功能、会员内容、管理入口、按钮置灰、次数限制等前端控制场景时，执行本方法论。
核心原则：UI 隐藏/置灰不是访问控制，必须证明后端同样不设防。

【标准测试链】
1. mcp__minihunt__get_page_state 看当前页 data：找 isAdmin/isVip/vipLevel/hasPermission/showXxx 等权限字段
2. mcp__minihunt__set_page_data 篡改（isVip=true、vipLevel=9）→ 观察 UI 是否解锁新入口/内容
3. 关键判定——对解锁后的功能发起真实请求：
- UI 解锁且接口正常返回数据 = 完整漏洞（前后端双缺失）
- UI 解锁但接口 403 = 纯前端展示问题（低危）
- 接口无需改 UI 直接可调 = 后端裸奔（mcp__minihunt__http_request 直测）
4. globalData 层：mcp__minihunt__get_app_data 看 userInfo/role 权限缓存；mcp__minihunt__wx_request 在逻辑层以篡改身份发请求（绕过渲染层限制）

【业务限制绕过】
- 次数存本地（storage/pageData）→ mcp__minihunt__set_page_data 或 mcp__minihunt__replay_api 篡改剩余次数
- 表单校验仅前端 → mcp__minihunt__http_request 直接构造提交（跳过协议同意、畸形数据）
- AB 实验/灰度开关（mcp__minihunt__get_app_data 的 flag）强制打开未上线功能

【验证铁律】每次状态篡改后必须 mcp__minihunt__get_http_captures/mcp__minihunt__http_request 确认服务端真实行为；只有 UI 变化没有接口数据返回 = 证据不足，不报漏洞（双通道互相印证）。
report_finding(type=vuln) 记录：篡改字段 + 服务端响应证据。
