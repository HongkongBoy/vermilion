---
name: minihunt-test-signature
description: 签名与加密参数逆向：从反编译源码定位sign/enc算法与盐值，伪造合法签名打通重放测试。
mcps: minihunt
---

# 签名与加密参数逆向

当请求带 sign/signature/token 校验导致 mcp__minihunt__http_request 篡改被拒时，执行本逆向方法论。这是打通支付/越权等所有测试的前置能力。

【定位签名算法】
1. mcp__minihunt__read_decompiled_file 按优先级搜：
- 关键词：sign、signature、_nonce、timestamp、md5、sha、hmac、aes、encrypt、secret、salt
- 请求封装层：request.js/http.js/utils/ 下的拦截器函数
- 常见模式：md5(参数排序拼接 + salt)、hmac-sha256(key, body)、自定义异或/移位
2. 确认四要素：参与签名的字段（全部参数还是白名单字段）、拼接顺序（按 key 排序？）、算法、盐/key 位置（硬编码 / 服务端下发 / 设备相关）

【判定可伪造性】
- 盐硬编码在源码 = 签名完全可伪造（本身也是中危泄露）
- key 来自登录响应 = 拿到即任意伪造
- key 与设备/时间强绑定 = 评估重放窗口（timestamp ±300s 常见）

【利用路径】
1. 伪造签名：用源码算法手动构造（mcp__minihunt__http_request 发送完整伪造包）
2. 不可伪造时的替代通道：
- mcp__minihunt__wx_request 逻辑层重放：走小程序自身网络栈，签名由原逻辑生成，仅改业务字段（改不到签名字段时最实用）
- mcp__minihunt__replay_api 原样重放：测防重放/幂等
- mcp__minihunt__set_page_data/tap 改页面状态后走真实 UI 流程生成合法报文
3. 时间戳重放窗口：原包捕获后 5-10 分钟内重放，测服务端是否真校验时效

【加固判断】签名校验返回固定错误码 vs 静默忽略（部分接口只验签名字段存在性——删掉 sign 仍成功=形同虚设，直接记录）。
发现盐硬编码/弱签名 report_finding(type=vuln)；签名打通后回填到支付/越权/工作流各 skill 的测试链。
