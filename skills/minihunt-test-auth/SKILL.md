---
name: minihunt-test-auth
description: 认证与会话：登录逻辑、短信验证码轰炸/绕过、JWT弱点、会话管理缺陷。
mcps: minihunt
---

# 认证与会话安全测试

涉及登录/注册/找回密码/验证码功能点时，执行本认证安全方法论。

【短信验证码接口】
1. mcp__minihunt__get_http_captures 抓发送验证码请求
2. 发送限制绕过（响应成功且手机收到 = 短信轰炸）：
- 号码混淆：+86 前缀、前加空格/%20、0 前缀
- 多号复用：phone=138x,139x、phone=138x&phone=139x、数组 ["138x","139x"]
3. 验证码缺陷：4/6 位数字验证码 mcp__minihunt__concurrent_request 并发猜解（先确认无错误锁定）；
响应包直接回显验证码；同一验证码可复用登录

【JWT/token】
1. mcp__minihunt__get_credentials 取 token，base64 解码 payload 看 user_id/role
2. none 算法：alg 改 none 删签名；payload 中 user_id 改他人直接发（后端若信 payload 即越权）
3. 弱密钥签名伪造

【登录逻辑】
- mcp__minihunt__read_decompiled_file 审计登录模块：硬编码账号密码、md5 密文直传接口
- 未授权接口拿到 md5 密文无需破解可直接登录
- 错误次数锁定测试：锁定后换 UA/指纹是否重置
- 短信登录改 phone 参数验证码不变 → 自己手机号收码登录他人账号

【会话】退出后旧 token 重放（mcp__minihunt__http_request）仍可用 = 会话未失效；多端登录互踢；token 长期有效。
发现即 report_finding(type=vuln) 记录。
