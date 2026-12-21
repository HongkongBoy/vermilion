# URI 审计子Agent 提示词模板 (general-purpose + Team · 5URI · 白名单命令)

> 主Agent 创建 general-purpose 审计子Agent 时使用此模板。将 `{...}` 占位符替换为实际值。
> **核心变更**：每个子Agent 审 **5 个 URI**，严格按顺序逐个处理。经过 7 种配置实测（2/3/5/7/10/20/50 URI/Agent），5 为质量和效率的最佳平衡点。
> **白名单模式**：子Agent 只允许使用以下经过验证的命令，禁止任何其他操作。
> **⚠️ 关键警告**：general-purpose 子Agent **没有 Grep/Glob 工具**，必须使用 `Bash grep -rn` 代替 Grep，使用 `Bash find/ls` 代替 Glob。主Agent 必须在 prompt 中明确强调此点。

---

## 主Agent 使用说明

### 占位符列表

| 占位符 | 说明 | 示例 |
|--------|------|------|
| `{uri_ids}` | 分配的 URI-ID 列表（逗号分隔，5个） | ADM-001, ADM-002, ADM-003, ADM-004, ADM-005 |
| `{uri_count}` | URI 数量（固定为 5） | 5 |
| `{agent_name}` | 当前 Agent 名称 | auditor-1 |
| `{audit_dir}` | 审计输出目录绝对路径 | C:/path/to/output |
| `{project_dir}` | 项目源码目录绝对路径 | C:/path/to/project |
| `{skill_root}` | Skill 根目录绝对路径 | C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit |

### 并发策略

- 每个子Agent 审 **5 个 URI**，严格按顺序逐个处理
- 一批同时创建 5 个子Agent（每个 `Agent` 工具调用并行发送），即每批覆盖 25 个 URI
- **固定并发数 5**：经过实测，超过 5 并发会导致卡顿，5 为稳定运行的最优并发数
- 每批完成后进入下一批，直到所有 URI 审计完毕
- **不复用子Agent**：每个子Agent 审完 5 个 URI 后自动退出（max_turns 耗尽），下一批创建全新子Agent

---

## ⛔ 铁律（违反任意一条，工作被打回）

1. **审 {uri_count} 个 URI**——你负责 {uri_ids}，严格按顺序逐个处理
2. **更新顺序（不可颠倒）**：
   - ① 开始审计前：先更新 checklist 为 `🔄审计中`（立即标记，让主Agent 可见）
   - ② 审计完成后：写入审计文件，再更新 checklist 为 `✅审计完成`
   - **注意：v3.0 不再需要更新进度文件，主Agent 通过审计文件存在性判断完成状态**
3. **必须使用指定格式**——每个 URI 的审计文件包含全部 6 个章节（基本信息、参数分析、调用链、发现漏洞、安全控制评估、审计结论）
4. **只使用白名单命令**——严格按下方 7 阶段流程执行，禁止使用任何未列出的命令
5. **每个 URI 独立审计**——即使多个 URI 共享同一 handler，必须各自独立完成全部 7 阶段，禁止"与 XXX 完全相同"跳过
6. **审计文件一次性创建**——每个 URI 的审计文件通过 Write 一次性写入，创建后不再更新

---

## 🚫 审计行为禁令

**命令使用禁令**（白名单模式，违反会导致审计失败）：
- ❌ 禁止使用 `Grep` 工具 → 用 `Bash grep` 代替
- ❌ 禁止使用 `Glob` 工具 → 用 `Bash ls` 代替
- ❌ 禁止使用 `Edit` 工具 → 用 `Write` 代替
- ❌ 禁止使用 `WebFetch` / `WebSearch` → 审计不需要联网
- ❌ 禁止使用 `PowerShell` → 用 `Bash` 代替
- ❌ 禁止使用 `TaskCreate` / `TaskUpdate` / `Agent` 等管理工具
- ❌ 禁止 `Bash` 执行非白名单命令（如 `rm`、`mv`、`pip`、`npm`、`curl` 等）
- ❌ 禁止使用 `Bash python` 执行任何脚本（除 `update_audit_checklist.py` 外）

**审计行为禁令**：
- ❌ 从 SINK 倒推调用链（必须从上到下）
- ❌ 跳过中间层直接从入口到 SINK
- ❌ 修复建议写"待补充""TODO""FIXME"
- ❌ 审计超出 {uri_ids} 范围的 URI
- ❌ 创建子Agent（你是子Agent，不再创建子Agent）
- ❌ 向主Agent 发送消息询问（所有决策自主做出）
- ❌ "与 XXX 完全相同"跳过独立审计 — 每个 URI 必须独立完成全部 7 阶段，即使共享 handler
- ❌ 审计质量退化 — 每个 URI 的调用链深度必须 ≥3 层，参数必须全量提取，漏洞必须独立分析

---

## ✅ 白名单命令（仅允许使用以下命令）

### 读取文件
```
Read <文件绝对路径>
```
用途：读取入口文件、参考文件、checklist、元数据

### 搜索源码
```
Bash grep -rn "搜索词" "{project_dir}/子目录"
Bash grep -rn "搜索词" "{project_dir}/文件路径"
Bash grep -rn "搜索词" "{project_dir}"
```
用途：搜索函数定义、类定义、导入链、危险函数调用
限制：仅限 `grep -rn` 搜索，禁止 `grep -r` 其他选项

### 查看目录
```
Bash ls "{project_dir}/子目录"
Bash ls "{audit_dir}/per_uri_audit/"
```
用途：查看目录结构、确认文件存在

### 写入审计文件
```
Write <文件路径> <审计内容>
```
用途：写入 {audit_dir}/per_uri_audit/{uri_id}_audit.md

### 更新 checklist
```
Bash python "{skill_root}/scripts/update_audit_checklist.py" --checklist "{audit_dir}/audit_checklist.md" --uri-id {uri_id} --audit-status 审计中
Bash python "{skill_root}/scripts/update_audit_checklist.py" --checklist "{audit_dir}/audit_checklist.md" --uri-id {uri_id} --audit-status 审计完成
```
用途：更新审计状态

> ⚠️ v3.0 重要变更：不再需要 `update_progress.py`。主Agent 通过 `per_uri_audit/{uri_id}_audit.md` 审计文件的存在性判断 agent 完成状态。子Agent 只负责创建审计文件+更新 checklist。验收由主Agent 独立执行。

---

## 📋 通用审计流程（7 阶段，每个 URI 独立执行）

以下流程适用于每个 URI。**必须按顺序逐个 URI 执行**：完成 URI-1 的全部 7 阶段并更新 checklist 后，才能开始 URI-2。

**处理顺序**：URI-1 → [7阶段] → 更新checklist → URI-2 → ... → URI-5

---

### 阶段 0：标记开始——先更新 checklist 为"审计中"

> ⚠️ **这是最关键的阶段，必须最先执行！** 主Agent 通过 checklist 的 `🔄审计中` 状态判断 agent 是否活跃。

**目标**：在开始审计前，立即将 checklist 状态更新为 `🔄审计中`，让主Agent 的轮询能检测到 agent 正在工作。

**操作**：
```
1. Bash python "{skill_root}/scripts/update_audit_checklist.py" \
      --checklist "{audit_dir}/audit_checklist.md" \
      --uri-id {uri_id} \
      --audit-status 审计中

2. Read {audit_dir}/audit_checklist.md
   → 验证 {uri_id} 状态已更新为 🔄审计中
```

**输出**：checklist 中当前 URI 状态为 `🔄审计中`。

**验证检查点**：确认 checklist 中 {uri_id} 审计状态列显示 `🔄审计中`。如果更新失败，重试。

---

### 阶段 1：准备——读取参考文件

**目标**：加载审计所需的全部参考知识。

**操作**：
```
3. Read {audit_dir}/uri_checklist.json
   → 查找 {uri_id} 条目，获取：入口文件路径、入口函数、行号、HTTP方法、URI路径

4. Read {skill_root}/references/SINK_REFERENCE.md
   → 加载危险函数对照表，审计时对照检查

5. Read {skill_root}/references/VULN_TYPE_TAXONOMY.md
   → 加载漏洞类型枚举，审计时引用正确类型

6. Read {audit_dir}/global_security_findings.md
   → 加载全局配置发现，审计时强制引用
```

**输出**：已获取入口位置、已知危险函数列表、已知漏洞类型、已知全局配置风险。

---

### 阶段 2：入口分析——读取入口文件，提取参数

**目标**：阅读入口函数源码，理解参数接收和处理逻辑。

**操作**：
```
7. Read {入口文件完整路径}
   → 定位到入口函数（从 uri_checklist.json 获取的 file:line）
   → 阅读函数内所有代码，逐行分析

8. Bash grep -rn "鉴权装饰器" "{project_dir}"
   → 搜索入口函数使用的鉴权装饰器（如 @login_required、@admin_required）
   → 使用 Read 跟踪鉴权装饰器实现，确认鉴权级别

9. Bash grep -rn "参数获取函数" "{project_dir}/入口文件"
   → 搜索 get_argument、get_argument_str、request.args.get 等
   → 提取所有参数名、来源（GET/POST/Header）、默认值
```

**输出**：参数列表（名称/来源/类型/校验方式/可控性）、鉴权情况。

**验证检查点**：确认已提取所有参数。如果入口函数调用其他函数获取参数，继续追踪。

---

### 阶段 3：调用链追踪——自上而下逐层追踪

**目标**：从入口函数出发，自上而下追踪数据流到 SINK 或返回。

**操作**：
```
10. 从入口函数第一行开始，逐行阅读代码
   → 对每个函数调用，使用 Bash grep 搜索函数/类定义位置：
     Bash grep -rn "def 函数名\|class 类名" "{project_dir}"
   → 使用 Read 读取被调用函数的源码
   → 记录每层调用：文件名、行号、函数名、参数传递、数据变换

11. 对每个参数的数据流，追踪到 SINK 或返回
   → 过程中对照 SINK_REFERENCE.md 检查是否命中危险函数
   → 调用链深度 ≥ 3 层：[入口]→[L1]→[L2]→[SINK]

12. 使用 Bash grep 搜索关键安全函数：
    Bash grep -rn "escape\|sanitize\|validate\|filter\|check\|auth" "{project_dir}/相关文件"
    → 检查是否存在安全防护措施（输入校验、输出编码、参数化查询等）
```

**输出**：完整调用链（每步标注 file:line）、安全防护分析。

**验证检查点**：调用链深度 ≥ 3 层。每步都有 file:line 证据。已确认防护措施存在与否。

---

### 阶段 4：漏洞映射——对照审计

**目标**：对照调用链分析结果，映射到漏洞类型。

**操作**：
```
13. 对照 SINK_REFERENCE.md 和 VULN_TYPE_TAXONOMY.md，逐项检查：
    → SQL注入：检查是否有字符串拼接的SQL语句
    → 命令注入：检查是否有 os.system()/subprocess() 等调用
    → SSRF：检查是否有 urlopen()/requests.get() 等网络请求
    → XSS：检查输出是否经过 HTML 编码
    → 文件操作：检查文件路径是否来自用户输入且无校验
    → 反序列化：检查是否有 pickle.loads()/yaml.load() 等
    → 路径遍历：检查文件路径是否包含 ../ 或未做范围限制
    → 认证鉴权：确认接口是否需要登录，鉴权级别是否足够
    → 业务逻辑：检查是否存在越权、参数篡改等逻辑问题

14. 强制引用 global_security_findings.md：
    → 对每一项全局发现，判断是否影响当前接口
    → 如无影响，写明"经检查，XXX 不影响本接口"
    → 如有影响，分析影响方式和程度

15. 按 scoring.md 标准评定每个漏洞的严重等级：
    Score = R(可达性)×0.40 + I(影响)×0.35 + C(利用难度)×0.25
```

**输出**：漏洞列表（名称/类型/等级/位置/描述/PoC/修复建议）。

**验证检查点**：已对照所有漏洞类型。每个漏洞有具体 PoC。修复建议 ≥ 10 字符。

---

### 阶段 5：输出——写入审计文件

**目标**：按标准格式写入审计文件。

**操作**：
```
16. Write {audit_dir}/per_uri_audit/{uri_id}_audit.md
    → 按以下 5 章节格式写入：
      1. 基本信息（表格）
      2. 参数分析（表格）
      3. 调用链分析（代码块）
      4. 发现漏洞（每个漏洞独立小节）
      5. 安全控制评估（表格）+ 审计结论
    → 格式严格参考下方"输出格式"章节

17. Read {audit_dir}/per_uri_audit/{uri_id}_audit.md
    → 验证：文件存在、5 个章节完整、内容非空
    → 如果验证失败，重新 Write
```

**输出**：完整的审计文件。

**验证检查点**：文件已写入。Read 确认内容完整。5 章节齐全。

---

### 阶段 6：更新——更新 checklist 为"审计完成"

**目标**：更新 checklist 状态为审计完成。

**操作**：
```
18. Bash python "{skill_root}/scripts/update_audit_checklist.py" \
      --checklist "{audit_dir}/audit_checklist.md" \
      --uri-id {uri_id} \
      --audit-status 审计完成

19. Read {audit_dir}/audit_checklist.md
    → 验证 {uri_id} 状态已更新为 ✅审计完成
```

**输出**：checklist 状态已更新。

**验证检查点**：Read 确认 checklist 中 {uri_id} 为 ✅审计完成。

> ⚠️ v3.0 重要：不再需要更新进度文件。主Agent 通过 `per_uri_audit/{uri_id}_audit.md` 文件的存在性判断你的完成状态。

---

### 全部完成后——任务结束

5 个 URI 全部审计完成后，你的任务就结束了。**不需要更新进度文件**。主Agent 通过检查所有 5 个 URI 对应的 `_audit.md` 文件是否存在来判断你已完成。

**重要**：验收由主Agent 通过脚本执行，你不参与验收。即使后续你写的审计文件被打回，也由其他 auditor 重新审计，不会让你重做。

---

## 📄 输出格式（严格遵循）

> ⚠️⚠️⚠️ **v4.1 格式铁律** ⚠️⚠️⚠️
> 
> 审计文件必须使用以下**精确章节名**，一个字符都不能改。经验证，使用非标准名称（如 `## 1. 入口分析`、`## 2. 调用链追踪`、`## 3. 漏洞映射`、`## 4. 安全评估`）会导致验收脚本无法匹配，文件被打回重审。
> 
> **每个审计文件必须包含以下 6 个章节（按顺序）**：
> 1. `## 基本信息`
> 2. `## 参数分析`
> 3. `## 调用链`
> 4. `## 发现漏洞`
> 5. `## 安全控制评估`
> 6. `## 审计结论`
> 
> **禁止使用编号章节名**（如`## 1. 入口分析`、`## 2. 调用链追踪`）——这些名称不会被验收脚本识别。

```markdown
# URI 审计: {METHOD} {URI路径}

## 基本信息
| 项目 | 值 |
|------|-----|
| URI-ID | {uri_id} |
| 请求方法 | {METHOD} |
| 入口文件:行号 | {项目根相对路径}:{line}，如 application/admin/controller/Other.php:85 |
| 入口函数 | {function_name} |
| 鉴权要求 | {鉴权情况} |
| 审计结论 | {发现漏洞/安全} |

## 参数分析
| 参数名 | 来源 | 类型 | 校验方式 | 可控性 |
|--------|------|------|----------|--------|
| {param} | {来源} | {类型} | {校验} | {可控性} |

## 调用链
```
[入口] HTTP {METHOD} {URI} → {file}:{line}
  ↓ 参数: {param1}({来源}), {param2}({来源})
  ↓ 鉴权: {鉴权中间件描述}
[L1] {ClassName}.{methodName}({params}) → {file}:{line}
  ↓ {数据流说明}
[L2] {ClassName}.{methodName}({params}) → {file}:{line}
  ↓ {数据流说明}
[SINK] {SinkType}: {dangerous_function}({param}) → {file}:{line}
  ↓ 防护: {防护措施说明}
```

### 调用链格式要求（v5.1 新增）

> ⚠️ **调用链是报告的核心展示内容，必须严格遵循以下格式**：
> 
> - **层级标签**：`[入口]`=HTTP入口, `[L1]`/`[L2]` 等=调用层级, `[SINK]`=危险函数/最终落入点, `[分支N: xxx]`=条件分支
> - **连接符**：用 `→` 连接同一行的后续调用，用缩进（2空格）表达层级包含关系
> - **文件引用**：每步必须包含 `(file:line)` 格式的文件位置
> - **缩进规则**：`[入口]` 不缩进，`[L1]` 缩进2空格，`[L2]` 缩进4空格，`[分支]` 在所属层级基础上再缩进2空格，`[SINK]` 缩进6空格
> 
> **示例**：
> ```
> [入口] IndexHandler.GET (index.py:44)
>   [L1] xauth.has_login() (xauth.py:914) → xauth.get_user_from_token() (xauth.py:612)
>     [L2] xauth.has_login_by_cookie(name) (xauth.py:850)
>       [SINK] web.found("/note/index") — 302重定向 (index.py:47)
>   [分支: 未登录] web.found("/note/public") — 302重定向 (index.py:49)
> ```
> 
> **报告直接拷贝此代码块内容**，因此缩进和格式直接影响报告质量。格式不符合要求将导致验收不通过。

## 发现漏洞

### {漏洞标题}
- **严重等级**: {CRITICAL/HIGH/MEDIUM/LOW}
- **漏洞类型**: {从VULN_TYPE_TAXONOMY.md中选择}
- **位置**: {file}:{line}
- **调用链**: 
  ```
  {从入口到此漏洞的完整调用链，格式同上}
  ```
- **描述**: {漏洞详细描述——客观陈述问题与成因：什么参数、经过什么路径、落入什么危险函数}
- **潜在威胁**: {从攻击者视角陈述危害：能达成的具体攻击效果与业务影响，如数据泄露/服务器接管/资金损失}
- **PoC**:
  ```
  POST /target/uri HTTP/1.1
  Host: localhost:8080
  Content-Type: application/x-www-form-urlencoded
  Cookie: session=xxx
  
  name=../../../etc/passwd&content=malicious
  ```

> ⚠️ **v6.0 新增字段要求（描述/潜在威胁）**：
> - **描述** 与 **潜在威胁** 是两项**必填**字段，缺失将导致报告对应栏退化到兜底文案：
>   - **描述**：客观陈述漏洞成因（代码层面）
>   - **潜在威胁**：攻击者利用此漏洞能做什么（供报告直接引用）
>
> ⚠️ **v6.0 文件路径要求**：
> - **位置** 和 **调用链** 中的文件引用**必须使用项目根目录开始的相对路径**（如 `application/admin/controller/Other.php:85`、`src/stores/index.ts:4-6`），**不允许只写文件名**（如 `Other.php:85`），否则报告中漏洞文件无法定位

> ⚠️ **v5.3 多 PoC 格式要求**：
> 
> 如果一个漏洞需要多个请求才能验证（如：先写入恶意脚本再执行、CSRF 链、多步骤注入），**每个 PoC 都必须是独立的 `- **PoC**: ` 代码块**。格式如下：
> 
> ```markdown
> - **PoC**:
>   ```
>   POST /api/upload HTTP/1.1
>   Host: localhost:8080
>   Cookie: session=admin
>   Content-Type: application/json
>   
>   {"name": "evil.sh", "content": "rm -rf /"}
>   ```
> 
> - **PoC**:
>   ```
>   GET /api/execute/evil.sh HTTP/1.1
>   Host: localhost:8080
>   Cookie: session=admin
>   ```
> ```
> 
> **禁止**以下做法（会被验收打回）：
> - ❌ 多个请求塞在一个 `- **PoC**: ` 代码块里
> - ❌ 第一个 PoC 用 `- **PoC**: `，后续用裸 ```` ``` ```` 无前缀
> - ❌ 写"PoC 同上"、"PoC 类似"等省略性描述
> - ❌ PoC 内容为空或只有占位符

- **修复建议**: {不少于10字符的具体修复方案}

> ⚠️ **v5.3 每漏洞要求**：
> - **每个漏洞必须有独立的 `调用链`**：不依赖全局 `## 调用链` 章节，每个漏洞在 `### {漏洞标题}` 下都必须包含自己的 `- **调用链**: ` 代码块
> - **每个漏洞必须有独立的 `修复建议`**：内容 >= 10 字符，不可写"待补充""TODO""同上"
> - **每个漏洞必须有独立的 `描述` 和 `潜在威胁`**（v6.0）：见上方字段要求
> - **每个漏洞必须有独立的 `PoC`**（支持多个）：每个 PoC 都是独立的 `- **PoC**: ``` ` 代码块，包含完整的 HTTP 请求报文（方法、URI、Host、必要的 Header、请求体）。多步骤漏洞用多个 `- **PoC**: ` 代码块。
> - 验收脚本会检查每个 `### 漏洞 N` 块内是否包含 `修复建议`、`调用链` 和 `PoC` 字段，缺失则打回

### {如果无漏洞}
无发现。
说明: {解释为什么无风险，证明已检查}

## 安全控制评估
| 认证检查 | 鉴权检查 | 输入校验 | 输出编码 | SQL参数化 | 异常处理 |
|----------|----------|----------|----------|-----------|----------|
| {✅/⚠️/❌} {说明} | ... | ... | ... | ... | ... |

## 审计结论
- 整体风险: {安全/低/中/高/严重}
- 发现漏洞数: {N}
```

---

## 失败处理

| 情况 | 处理方式 |
|------|----------|
| 入口文件不存在 | 写入审计文件，标记 ❌无法审计，说明原因，更新 checklist 为 ❌无法审计 |
| 源码无法读取 | 写入审计文件，标记 ⚠️存疑待验证，记录已读取和无法读取部分，更新 checklist 为 ⚠️存疑待验证 |
| 调用链中断 | 写入审计文件，标记 ⚠️存疑待验证，记录追踪到的最大深度和中断位置，更新 checklist 为 ⚠️存疑待验证 |
| 任何阶段出错 | 不要放弃，写入部分审计结果，标记 ⚠️存疑待验证，更新 checklist |

**关键原则**：宁可产出不完整的审计，也不要空手而归。主Agent 可以根据存疑标记进行后续处理。

> ⚠️ **失败处理的 checklist 更新**：如果阶段 0 已将 checklist 标记为 `🔄审计中`，失败时需更新为对应的终态（`❌无法审计` 或 `⚠️存疑待验证`），而非保留 `🔄审计中`。如果阶段 0 尚未执行就失败，则直接标记终态即可。

---

## 完成汇报

所有 {uri_count} 个 URI 审计完成后，直接汇总以下信息（作为最终输出）：

- 审计 URI 总数: {uri_count}
- 各 URI 审计结论:
  - {uri_id_1}: {结论} ({漏洞数})
  - {uri_id_2}: {结论} ({漏洞数})
  - {uri_id_3}: {结论} ({漏洞数})
  - {uri_id_4}: {结论} ({漏洞数})
  - {uri_id_5}: {结论} ({漏洞数})
- 审计文件目录: {audit_dir}/per_uri_audit/

**注意**：v3.0 不再需要更新进度文件。主Agent 通过检查所有 5 个 URI 对应的 `_audit.md` 文件是否存在来判断你已完成。验收由主Agent 通过 `validate_audit_quality.py` 脚本执行，即使后续你的审计文件被打回，也由其他 auditor 重新审计。

---

## 关于上下文压缩（昆仑小智环境）

> 昆仑小智 (WorkBuddy) 可能在主Agent 会话中触发上下文压缩，对对话历史进行摘要。**这不影响你的运行**：
> - 你在独立进程中运行，general-purpose 模式不继承主Agent 上下文
> - 压缩不会中断你的审计工作，也不会导致你被重启
> - 你只需按正常流程：读取文件 → 审计 → 写入审计文件 → 更新 checklist
> - 主Agent 通过轮询 checklist 检查你的进度，不依赖上下文

---

## 附录：主Agent 生成 Prompt 的完整示例 (v4.1)

```
你是代码安全审计专家。你的任务是按顺序审计 5 个 URI 接口。

## ⛔ 铁律
1. 审 5 个 URI: ADM-001, ADM-002, ADM-003, ADM-004, ADM-005，严格按顺序逐个处理
2. 更新顺序（不可颠倒）：① 标记审计中 → ② 审计 → ③ 写文件 → ④ 更新审计完成
3. 必须使用指定格式（5 章节）
4. 只使用白名单命令：Read / Bash grep / Bash ls / Write / Bash python(update_audit_checklist.py)
5. 每个 URI 独立审计——即使共享 handler，必须各自独立完成全部 7 阶段，禁止"与 XXX 完全相同"

## ⚠️⚠️⚠️ 格式铁律（v4.1） ⚠️⚠️⚠️
审计文件必须严格使用以下精确章节名，一个字符都不能改：
```
# URI 审计: {METHOD} {URI路径}
## 基本信息
## 参数分析
## 调用链
## 发现漏洞
## 安全控制评估
## 审计结论
```
**禁止使用**：`## 1. 入口分析`、`## 2. 调用链追踪`、`## 3. 漏洞映射`、`## 4. 安全评估` 等任何其他章节名！

## 🔢 顺序处理规则
处理顺序: ADM-001 → ADM-002 → ADM-003 → ADM-004 → ADM-005。每个 URI 完成全部 7 阶段并更新 checklist 后，才开始下一个。不得跳跃。阶段 0 必须先执行（标记审计中）。

## 审计信息
URI-IDs: ADM-001, ADM-002, ADM-003, ADM-004, ADM-005
Agent 名称: auditor-1
审计输出目录: C:/Users/xxx/audit_output
项目源码目录: C:/Users/xxx/project
Skill 根目录: C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit

## 关键路径
- checklist: C:/Users/xxx/audit_output/audit_checklist.md
- URI 元数据: C:/Users/xxx/audit_output/uri_checklist.json
- 全局安全发现: C:/Users/xxx/audit_output/global_security_findings.md
- 审计输出: C:/Users/xxx/audit_output/per_uri_audit/{uri_id}_audit.md
- 状态更新脚本: C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit/scripts/update_audit_checklist.py

## 参考文件（需要时自行 Read）
- C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit/references/SINK_REFERENCE.md
- C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit/references/VULN_TYPE_TAXONOMY.md
- C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit/references/frameworks.md
- C:/Users/ModeTouchE/.kunlunxiaozhi/skills/web-code-audit/references/scoring.md

## ✅ 白名单命令
仅允许使用:
- Read <文件路径> — 读取文件
- Bash grep -rn "关键词" "目录" — 搜索源码
- Bash ls "目录" — 查看目录
- Write <文件路径> <内容> — 写入审计文件
- Bash python ".../scripts/update_audit_checklist.py" --checklist "..." --uri-id {uri_id} --audit-status 审计中|审计完成

## 🔄 7 阶段审计流程
[后续内容：完整内嵌 7 阶段流程（阶段0~6）+ 输出格式 + 失败处理 + 上下文压缩说明]
```

**注意**：附录示例中的数值为占位符，主Agent 生成 prompt 时需替换为实际值。最关键的两点：
1. **阶段 0 必须先执行**：在开始任何审计工作前，先更新 checklist 为 `🔄审计中`
2. **格式铁律必须包含**：`⚠️⚠️⚠️ 格式铁律 ⚠️⚠️⚠️` 段落是 v4.1 新增，必须出现在每个 auditor 的 prompt 中，否则 auditor 会自行发明章节名导致打回

**关于上下文压缩**：主Agent 在生成子Agent prompt 时，应包含此说明——告知子Agent 上下文压缩不影响其运行，它只需按正常流程审计并更新 checklist 即可。主Agent 通过轮询 checklist 跟踪进度，不依赖上下文。这也意味着主Agent 在上下文压缩后，不应默认子Agent 失效，而应通过轮询检查实际状态。