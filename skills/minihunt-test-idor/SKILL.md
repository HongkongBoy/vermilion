---
name: minihunt-test-idor
description: 越权测试（IDOR/BOLA）：对携带对象标识的接口做水平/垂直越权。涉及查看/修改/删除用户数据的功能点时使用。
mcps: minihunt
---

# 越权测试（IDOR/BOLA）

测试涉及「查看/修改/删除属于用户的数据」的功能点时，执行本越权方法论。

【对象标识识别】从 mcp__minihunt__get_http_captures 捕获的请求中找出所有对象引用：
- URL 路径与查询参数：/orders/1042、?user_id=1001
- 请求体字段：{"addressId":5}、{"userId":1001}
- 编码标识：base64/hex 编码的 ID（先解码确认结构再改）
- 云函数参数：mcp__minihunt__call_cloud 的 data 中的 id 类字段
优先测试敏感对象：订单/收货地址/发票/优惠券/工单/消息/简历。

【水平越权标准流程】
1. 用当前账号触发功能，mcp__minihunt__get_http_captures 拿基准请求与响应（记下自己的数据）
2. mcp__minihunt__http_request 构造变体（自动带登录态与微信指纹）：
- 直接替换：id=1042 → 1041/1040（相邻值优先）
- 遍历探测：相邻 3-5 个 ID 各发一次，对比响应差异
- 参数污染：?id=1042&id=1041；JSON 包装：{"id":[1041]}、{"id":{"id":1041}}
- 同义字段：userId ↔ userid ↔ user_id；/api/User ↔ /api/user
- 路径变体：尾斜杠 /、双斜杠 //、/./、%00 截断
3. 判定：返回他人数据（与自己数据不同且结构一致）= 水平越权。
403/空数据/无权限提示 = 已防护；返回 200 但数据为空不算，需用确定存在的 ID 复验。

【垂直越权】
- mcp__minihunt__read_decompiled_file 找管理端接口命名：admin/、manage/、audit、xxxByUserId、getUserInfoByUsername，用普通账号登录态直接调用
- mcp__minihunt__set_page_data 改 isAdmin/role 后 UI 出现管理入口不算漏洞，必须证明对应后端接口普通身份调用也成功
- 无需登录即可用订单号/手机号直查详情 = 未授权访问

【误报排除】响应业务错误而非 4xx 时先对比原生请求差异（可能是风控软拦截）。
发现即 report_finding(type=vuln, title='水平越权-对象名', detail=接口+参数+证据对比)。
