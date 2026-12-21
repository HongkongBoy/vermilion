---
name: web-code-audit
description: >
  Web 代码安全审计流水线。对授权项目的源码做 URI 全量映射 → 全局配置扫描 →
  逐 URI 深度审计 → 质量 Gate → Word+Excel 报告。覆盖 Java/PHP/Python/JS/TS/Go/C#/Ruby/Rust/C/C++。
  仅在代码审计场景使用，不做运行时渗透、黑盒扫描。
---

# Web 代码安全审计

一套**脚本驱动 + 逐 URI 深度审计**的代码审计流水线。你（Worker）会收到 Planner 分派的意图，每条意图是本流水线的其中一步；逐步执行并产出对应工件。

## 核心概念：audit-dir（审计输出目录）

全部中间状态存放在一个审计输出目录（audit-dir）里，脚本靠它做状态机：

```
{audit-dir}/
├── uri_checklist.json        # Step1: URI 全量清单（scan_uri.py 产出）
├── audit_checklist.md        # 审计状态文件（哪些 URI 已审/待审/通过）
├── per_uri_audit/            # Step3: 每条 URI 的审计文件（{ID}_audit.md）
├── global_security_findings.md  # Step2: 全局配置安全发现（audit_config.py 产出）
├── workflow_status.md        # 流程状态（当前步骤）
└── {项目}_安全审计报告_{ts}.docx / {项目}_漏洞清单_{ts}.xlsx  # Step4 报告
```

audit-dir 通常放在任务工作目录下（如 `audit-output/`），由 Planner 在第一条意图里指定并沿用。

## 分步流程（Worker 按意图执行其中一步）

### Step 1: URI 全量映射
```bash
python {skill}/scripts/scan_uri.py --project {项目路径} --output {audit-dir}/uri_checklist.json
python {skill}/scripts/generate_audit_checklist.py --audit-dir {audit-dir} --project-name "{项目名}"
python {skill}/scripts/validate_uri_list.py --audit-dir {audit-dir}
```
产出 URI 清单 + 审计 checklist。**这是"一网打尽"的关键**：所有 HTTP 端点都必须进清单，不遗漏。

### Step 2: 全局配置安全扫描
```bash
python {skill}/scripts/audit_config.py --project {项目路径} --audit-dir {audit-dir}
```
产出 `global_security_findings.md`：框架级共性问题（Shiro 白名单、MyBatis ${} 注入、硬编码凭据、敏感配置等）。逐 URI 审计时**必须引用**这里的发现。

### Step 3: 逐 URI 深度审计（核心）
审 checklist 里分配给本意图的 URI，每个产出 `per_uri_audit/{ID}_audit.md`。审计纪律见下方「逐 URI 审计纪律」。确认的漏洞用 `report_finding` 报出。

### Step 3.5: 质量 Gate
```bash
python {skill}/scripts/validate_audit_quality.py --audit-dir {audit-dir} --incremental --update-checklist
```
校验每条审计文件的完整性（调用链、参数、修复建议、severity、PoC）。不合格打回重审。

### Step 4: 报告生成
```bash
python {skill}/scripts/step4_report.py --audit-dir {audit-dir} --project {项目路径}
```
一步产出 Word 报告 + Excel 漏洞清单。**依赖 python-docx / openpyxl**，缺失时先 `pip install python-docx openpyxl`。

---

## 逐 URI 审计纪律（核心，决定审计质量）

**严格按 `references/SUBTASK_PROMPT_TEMPLATE.md` 的 7 阶段流程**（标记审计中 → 准备 → 入口分析 → 调用链追踪 → 漏洞映射 → 输出 → 更新）。硬性要求：

1. **调用链 ≥ 3 层**：入口 Controller → Service → DAO/Mapper → SQL/危险函数，`[入口] Func (file:line) → SubFunc (file:line)` 代码块格式。
2. **参数全量提取**：每个 URI 列出全部参数（参数名 | 来源 | 类型 | 校验 | 可控性）。
3. **不漏漏洞类型**：对照 `references/VULN_TYPE_TAXONOMY.md`（注入/认证/授权/反序列化/文件操作/SSRF/加密/配置/业务逻辑/供应链），逐类排查。
4. **跨语言 Sink 参考**：`references/SINK_REFERENCE.md`。
5. **定级标准**：`references/scoring.md`（Critical/High/Medium/Low 四档，含业务视角：可达性 × 影响 × 利用难度）。
6. **框架认证定位**：`references/frameworks.md`（各框架中间件入口）。
7. **PoC**：每类漏洞给出可复用 PoC（HTTP 报文 + 预期效果），没有就先按参数分析表构造。
8. **修复建议 ≥ 10 字符**，具体到代码落点。

**审计示例格式**：`references/AUDIT_EXAMPLE.md`。

---

## 报告维度（10 个安全维度全覆盖）

D1 注入 / D2 认证 / D3 授权 / D4 反序列化 / D5 文件操作 / D6 SSRF / D7 加密 / D8 配置 / D9 业务逻辑 / D10 供应链。

越权、信息泄露、业务逻辑这类**业务语义漏洞**是重点——不是只看技术规则，要理解"这个系统的敏感数据、权限边界、业务流"。

---

## 红线

- 只做静态审计，不改源码、不跑未授权命令、不触发破坏性操作。
- 脚本告警不等于漏洞，逐条 Read 源码核对（不可达/框架防护/业务需要 = 误报）。
- 漏洞按等级全部 report_finding（Critical/High/Medium/Low 四档不遗漏），低危也报 severity=low。
- 不偷懒"与 XXX 相同跳过"，每个 URI 独立审计。

## 脚本清单（scripts/ 目录，纯 Python）

| 脚本 | 用途 |
|---|---|
| scan_uri.py | URI 全量扫描 + 框架检测 |
| generate_audit_checklist.py | 生成审计 checklist |
| validate_uri_list.py | URI 清单审查 |
| audit_config.py | 全局配置安全扫描 |
| update_audit_checklist.py | 更新 checklist 状态 |
| validate_audit_quality.py | 质量 Gate（调用链/参数/修复建议/PoC 校验）|
| generate_audit_data.py / generate_report.py / generate_vulnlist.py | 聚合 + Word/Excel 生成 |
| step4_report.py | 统一报告入口 |