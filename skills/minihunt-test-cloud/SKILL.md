---
name: minihunt-test-cloud
description: 云函数与微信开放能力：云函数鉴权绕过、openid/CloudID伪造、AppSecret泄露利用链。
mcps: minihunt
---

# 云函数与微信开放能力

小程序使用 wx.cloud 或出现 AppSecret/商户号泄露时，执行本微信特有攻击面方法论。

【云函数鉴权测试】
1. mcp__minihunt__capture_cloud 开启 → 操作业务 → mcp__minihunt__get_cloud_calls 看全部云函数调用
2. mcp__minihunt__static_scan + mcp__minihunt__read_decompiled_file 提取云函数名清单（重点 user/admin/order/pay/get/update/delete 命名）
3. mcp__minihunt__call_cloud 直接调用测试：
- 未鉴权：不带身份参数直接调，返回数据 = 云函数未校验调用者
- 身份伪造：data 传 openid:'受害者openid' —— 云函数若用 event.openid 而非 cloud.getWXContext().OPENID 判身份即可冒充他人
- CloudID 伪造：构造 {"xxxClooudID":{"cloudID":"x","data":{"phoneNumber":"伪造值"}}} 传给消费开放数据的云函数，云函数直接读 e.xxx.data 即被伪造（正确实现应校验 OPEN_DATA_INFO）
4. 判定：响应含他人数据/敏感操作成功

【AppSecret 泄露利用】
1. mcp__minihunt__scan_sensitive 命中 AppSecret → mcp__minihunt__read_decompiled_file 确认 AppID+Secret 配对上下文
2. 危害验证（授权范围内）：
- GET https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=X&secret=Y 取接口凭证
- 凭证可发客服消息（钓鱼）、获取用户手机号、生成小程序码 = 接管服务端能力
3. 报告写明：泄露位置 + 验证方式 + 影响面

云函数漏洞 report_finding(type=vuln) 注明函数名与伪造参数。
