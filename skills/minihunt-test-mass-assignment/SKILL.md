---
name: minihunt-test-mass-assignment
description: Mass Assignment：注册/资料/下单接口冗余字段注入isAdmin/role/price被服务端接受。
mcps: minihunt
---

# Mass Assignment 批量赋值

对创建/更新类接口（注册、改资料、下单、改地址）测参数批量赋值漏洞。

【原理】服务端用请求体直接绑定 ORM 实体，客户端多传的字段被「好心」赋值。

【测试流程】
1. mcp__minihunt__get_http_captures 找 POST/PUT 创建/更新接口，观察请求体字段结构（框架会回显完整实体字段名风格）
2. mcp__minihunt__http_request 重发原请求，附加特权/价格字段（一次一批，观察哪个被接受）：
- 身份类：isAdmin:true、role:"admin"、userType:1、level:9、vip:true、verified:true、status:1
- 价格类（下单/充值）：price:0.01、discount:100、amount:0、totalFee:0
- 审核类：auditStatus:1、isAuth:true、checkStatus:2
3. 判定：
- 请求 200 且 mcp__minihunt__get_page_state/mcp__minihunt__get_app_data 或重新查询显示身份/价格生效 = 漏洞成立
- 200 但字段被忽略 = 已防护（实体白名单/DTO）
- 400/参数错误 = 有校验
4. 下单接口价格字段生效时，配合真实 0.01 元最小订单验证（红线 skill）

【变体】
- 字段名风格跟随原请求：原 camelCase 试 camelCase 与 snake_case 两套
- 嵌套实体：{"user":{"role":"admin"}}、{"profile.role":"admin"}
- JSON 数组/对象包裹：{"role":["admin"]}

【与前端篡改 skill 区分】mass assignment 是「多塞字段」，前端鉴权篡改是「改已有字段」；两者可链式组合提高影响。
report_finding(type=vuln, detail=注入字段+生效证据)。
