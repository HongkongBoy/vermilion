---
name: minihunt-test-injection
description: SQL注入与注入类：JSON体注入、报错探测、布尔/时间盲注、命令/模板注入。
mcps: minihunt
---

# SQL注入与注入类漏洞

对带查询/筛选/排序/搜索参数的接口测注入类漏洞。

【入口识别】
- mcp__minihunt__get_http_captures 找携带用户输入进查询的参数：keyword、search、orderBy、filter、id
- mcp__minihunt__read_decompiled_file 确认后端栈：报错页特征、SDK 字符串（Java+MyBatis/PHP+ThinkPHP/Python+Django）→ 决定 payload 方言

【JSON 体注入】小程序接口多为 JSON：
- 字符串位：{"keyword":"x'"}、"x\""、"x' OR '1'='1"
- 数字位：{"id":"1 OR 1=1"}（字符串型数字位最易漏防）
- 排序位注入：orderBy=id → orderBy=(SELECT 1)、orderBy=id;--
- 二阶注入：注册昵称/收货人存 payload，在后台展示或导出处触发

【探测与确认】
1. 报错探测：单双引号、%27 反编码、')[' 不平衡括号 → 响应含 SQL 报错即存在
2. 布尔盲注：id=1 AND 1=1 vs id=1 AND 1=2 对比响应差异（内容/长度/状态码）
3. 时间盲注：MySQL sleep(3)、PostgreSQL pg_sleep(3)、MSSQL waitfor delay'0:0:3'，响应延迟 ≥ 基准 3 秒且重复 2 次稳定
4. 无回显可试 mcp__minihunt__wx_request 逻辑层重放绕过前端编码

【命令/模板注入】
- 导出/文件名/渲染类参数：|id、`id`、$(id)、{{7*7}}、${7*7}
- 验证以响应回显或明确时间差为准，不执行破坏性命令

【样本控制】确认存在即停：拿到 DB 名/版本/字段数即够报告，不 dump 数据（见红线 skill）。
WAF 拦截时记录拦截特征，注入变体（大小写/注释/编码）最多试 3 轮，不硬耗。
report_finding(type=vuln, detail=参数+payload+差异化证据)。
