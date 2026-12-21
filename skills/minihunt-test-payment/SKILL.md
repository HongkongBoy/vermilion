---
name: minihunt-test-payment
description: 支付与交易逻辑：价格篡改、字段联动、0元购、假支付、退款。涉及下单/支付/充值/兑换/退款时使用。
mcps: minihunt
---

# 支付与交易逻辑测试

遇到订单创建、支付、充值、兑换、退款类功能点时，执行本交易逻辑方法论。

【价格篡改·逐字段试错法】
1. mcp__minihunt__capture_proxy(action='start') → 完整走一遍下单 → mcp__minihunt__get_http_captures 找创建订单接口
2. 请求带 sign：先删除 sign 重放（部分仅前端校验）；仍校验则改走 mcp__minihunt__wx_request 逻辑层重放或 UI 模拟（tap/fill 走真实流程生成合法报文）。无 sign：mcp__minihunt__http_request 直接篡改
3. 一次只改一个字段，观察响应变化逐步逼近：
- 价格 price/amount/fee → 0.01、0、0.001、负数 -1
- 数量 count/num/quantity → 负数、0、超大值
- 身份类型 passengerType/userType/level → 出现「价格不匹配」响应说明价格由类型决定，两字段需配套修改（如 passengerType=2 + ticketPrice=50 的儿童组合）
- 套餐/舱位 seatId/packageId → 低价套餐 ID 配高价场景
- 精度：555 → 0555、555 → 555.00（部分服务端只校验位数）
4. 联动策略：当服务端校验「类型-价格」对应时，寻找它未校验的第三维度（如舱位等级）单独篡改

【0元购】
- 优惠券/积分抵扣字段（couponId/discount/points）→ 抵扣金额 > 订单金额
- 免费额度类业务（如携童免费）伪造身份字段触发免费条件，下单后把身份改回自己

【支付状态】
- 找支付结果查询/回调接口，篡改 payStatus/status 测试假支付
- 改价格下单 → 真实支付 0.01 → 观察订单是否变已支付

【退款】退款金额篡改、已退款订单重复申请（配合竞态 skill）。
判定以订单实际状态变化为准；report_finding(type=vuln) 记录完整证据链：原始包 → 篡改包 → 订单状态。
