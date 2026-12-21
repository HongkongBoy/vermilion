---
name: minihunt-test-ssrf
description: SSRF与URL资源加载：头像/导入/webhook等URL参数的服务端请求测试与危害验证。
mcps: minihunt
---

# SSRF 与 URL 资源加载

接口中出现「服务端代为请求 URL」的场景测 SSRF。

【入口识别】
- mcp__minihunt__get_http_captures 找 URL 类参数：avatarUrl、fileUrl、callbackUrl、webhook、importUrl、cover、preview
- 典型场景：上传头像（服务端转存）、文件导入、富文本图片拉取、消息推送回调、分享卡片封面
- mcp__minihunt__read_decompiled_file 搜 upload/download/fetch/pull 类接口定义

【测试梯度】
1. 探测回显：URL 指向受控点（自己的测试服务器/可回显服务），看响应或内容回显
2. 无回显时用时间差与状态差异判断：可解析域名 vs 不可解析域名的响应差异
3. 内网探测（谨慎、少量）：仅验证可达性，如 127.0.0.1:8080、10.0.0.1 各发 1 次，看响应差异，不批量扫内网
4. file://、dict://、gopher:// 协议试探各 1 次，有回显即可证明

【危害验证】
- 证明能打到内网服务 banner（如 Nacos/ES 的版本响应）即足量
- 云元数据仅试 169.254.169.254 一次验证可达性，拿到了也不深入利用

【变体】IP 表示法（0x7f000001、2130706433）、DNS 重绑记录为线索不实施。
样本控制：不建隧道、不做内网横移。
report_finding(type=vuln, detail=入口参数+可达证据+影响描述)。
