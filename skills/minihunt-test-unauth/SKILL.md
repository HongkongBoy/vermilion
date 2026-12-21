---
name: minihunt-test-unauth
description: 未授权接口挖掘：从反编译源码提取接口清单，批量测鉴权缺失与隐藏管理接口。
mcps: minihunt
---

# 未授权接口挖掘

阶段一完成后对接口面做深度覆盖时，执行本未授权接口挖掘方法论。

【接口清单构建】
1. mcp__minihunt__read_decompiled_file 遍历定位网络层：app-service.js、services/、api/、request.js、http.js、config.js、app-config.json
2. 提取接口路径：
- baseUrl/host/apiPrefix 常量附近的字符串拼接
- 高危动词命名：getUserInfo、queryXxxByOpenid、listAll、exportXxx、downloadFile
- 配置文件里的后台路由表
3. 与 mcp__minihunt__get_http_captures 动态捕获交叉：源码有但从未被调用的接口 = 隐藏接口（管理端/内部接口），优先测试

【鉴权缺失批量验证】
1. 无登录态直连：mcp__minihunt__http_request 不带 Cookie/Authorization 调 GET 类接口，返回业务数据（非 401/403）= 未授权访问
2. 弱鉴权：带任意伪造 token（Bearer test）返回 200 = 鉴权形同虚设
3. 高危接口优先 + 分页放大（pageSize=1000）：export/getAll/getUserList/queryByPhone 类

【信息泄露审计】返回体中手机号/身份证/银行卡明文 = 敏感信息泄露；
接口给全号而前端才打码 = 后端泄露漏洞（前端打码不算防护）。

【误报排除】公开数据接口（商品/文章）不算未授权；需签名但未校验签名有效性的接口注明「签名可伪造」。
发现 report_finding(type=vuln, detail=接口+无凭证请求响应证据)。
