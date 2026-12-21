---
name: minihunt-test-workflow
description: 工作流滥用与状态机：流程跳步、订单状态回退、webhook伪造、验证绕过、限流绕过。
mcps: minihunt
---

# 工作流滥用与状态机测试

对多步骤业务流程（注册认证、下单支付、充值提现、审核、找回密码）执行工作流滥用测试。

【流程跳步】
1. mcp__minihunt__capture_proxy 完整走一遍流程，记录每一步请求序列
2. 跳过中间步骤：直接调最终步骤接口；步骤 1 → 步骤 3（跳过 2）；
- 邮箱/实名/CAPTCHA 验证环节：跳过验证直接调验证后才能调的接口（如直接调 /monitoring/enable 而不做验证）= 验证仅 UI 层
3. 验证 token 跨账号复用：A 账号的验证 token 给 B 账号的验证接口用

【状态机滥用】
- 枚举订单/工单状态流转，尝试非法跳转：待支付 → 直接改已完成（PATCH status）；已完成 → 回退待支付后重新触发优惠
- 重复执行不可重复步骤：已核销的券再核销、已退款订单再退款
- mcp__minihunt__get_http_captures 对比正常状态字段值（status/payState/orderState 的枚举值），mcp__minihunt__http_request 遍历非法值

【支付回调伪造】
- 源码/流量中找支付回调端点（notify/callback/webhook）
- 无签名直接 POST 伪造成功报文；有签名字段先试空值/原样重放（测防重放幂等）；
- 重放未修改的原始回调 2 次看是否重复入账 = 缺幂等

【限流绕过】
- 对被限频接口轮换 X-Forwarded-For/X-Real-IP/True-Client-IP（每请求换 IP）
- Cookie 清除/换账号/换 UA 对比限流维度；响应头带 X-RateLimit 观察重置窗口
- 短信/邮件发送接口优先测（配合红线：只对测试手机号）

【Gate 0 三问】每条发现自问：攻击者现在能做什么（具体）？受害者损失什么（具体）？从零 10 分钟内可复现吗？三问不过不记录。
report_finding(type=vuln) 附完整请求序列与状态变化证据。
