# vermilion


> [!WARNING]
> 仅限你拥有明确授权的系统、自有环境与隔离靶场。意图审核、提示词、正则拦截、模型裁决和人工确认都只是辅助控制，**不能替代授权边界、网络 ACL、目标隔离与操作者判断**。请勿将“网络可达”视为“获得授权”。

> [!NOTE]
> **1.0.8 自动部署与新增**：Windows 发布包在 1.0.7 自动部署基础上，新增 **WebFuzz（replayd 旁挂）**并随 `启动.bat` 自动准备；同时提供漏洞证据闭环/报告中心与可选安全 MCP 工具包（Java Chains / MemShellParty，仅在设置页手动安装）。双击 `启动.bat` 会自动准备 PostgreSQL、ZAP、沙箱和 **MobSF**，并将 MobSF 地址/API Key 自动写入数据库；检测到 Java 时自动启动并注册 **Godzilla MCP**，检测到 Python 3.10+ 时自动补齐 Python 依赖并启动 **minihunt**。`启动.bat` 不安装 Java/Python 本身，缺少相应运行时会跳过该组件并在控制台提示。完整变更与边界见 [CHANGELOG.md](CHANGELOG.md) 和部署说明。

> [!IMPORTANT]
> **沙箱/蜜罐**：当前源码包含「沙箱隔离 + 蜜罐识别与规避」实现——`sandbox/`、`runner/`、`transporttls/`、`honeypotrules/` 包，cmd 的 `-runner` / `-sandbox-supervisor` / `-sandbox-egress-proxy` 模式与控制面接线；`启动.bat` 会调用 `sandbox/ensure-sandbox.ps1` 自动确保 `sandbox-egress` / `sandbox-supervisor` 容器并给 vermilion 传沙箱 flags。**Windows 部署见 §3.2**。OWASP ZAP MCP 预置（Docker 容器 `vermilion-zap`，127.0.0.1:8282，Authorization 头直接是密钥，来自 `VERMILION_MCP_SECRET_ZAP_KEY`，**无 Bearer 前缀**）与独立 Burp 数据包导出见 §2.7、§4.6。

## 目录

- [一、入门与项目总览](#一入门与项目总览)
- [二、任务创建、执行与编排](#二任务创建执行与编排)
- [三、安全控制与隔离执行](#三安全控制与隔离执行)
- [四、资产、证据与可观测性](#四资产证据与可观测性)
- [五、部署、升级与系统运维](#五部署升级与系统运维)
- [六、附录](#六附录)

## 一、入门与项目总览

### 1.1 项目简介

vermilion 具备自主渗透、探索图、Planner-Worker、MCP、Skill 和报告能力。改造重点是把主要由 AI 自动推进的流程，扩展为一套**场景可配置、流程可控**的任务系统。能力对比见 [§1.4](#14-能力对比)。

### 1.2 版本、发布状态与默认值

| 版本 | 发布状态 | 范围 |
| --- | --- | --- |
| **0.1.2～0.1.7** | 已发布 | 意图审核、场景与模板、自定义执行器、Finding 编排、内网拓扑、任务轨迹、资产与凭据重构、Guard 规则管理及独立更新源等能力 |
| **0.1.8** | 已发布 | 场景独立组件、Guard `judge` 与 ask 模型预审、Traffic 私有入口（历史发行说明；沙箱/反蜜罐当前实现见 §3.2） |
| **1.0.8** | 最新发布 | WebFuzz replayd 旁挂、漏洞证据闭环/报告中心、可选安全 MCP 工具包；Windows 包纳入 WebFuzz 与安全插件构建上下文并自动准备 WebFuzz；修复任务归档快照与新建任务跳转，移除旧任务卡片页 |
| **1.0.7** | 已发布 | 纯 Docker 首次部署修复（全新库、无本机 OpenSSL）；MobSF 自动部署并自动写入配置；Godzilla MCP 随包自动启动/注册；minihunt 自动启动并补齐 Python 依赖 |
| **1.0.6** | 已发布 | Windows 一键启动（自动 PostgreSQL + config.json）；修复批处理中文解析与长参数截断；容器挂载目录变化自动重建 |
| **1.0.5** | 已发布 | 修复沙箱 Egress 全部 502（补回 SetSandboxUpstreamProxy 接线）；修复镜像升级不自动重建容器；其余同 1.0.4 |
| **1.0.4** | 已发布 | 沙箱隔离 + 蜜罐识别与规避；ZAP MCP / Burp 导出；CTF 场景；工作台 UI 设计 A；流量/对话归属修复（注意：该版沙箱经 Egress 的 HTTP 请求会 502） |
| **1.0.3** | 已发布 | 发布包清理（不含个人配置/运行数据）；对话页状态实时显示「运行中」并对齐；仪表盘左右卡片上下对齐 |
| **1.0.2** | 已发布 | 默认主题恢复「朱红粗野」并迁移旧主题设置；系统配置页单列列表；Windows 发布包与本地部署对齐（minihunt / 启动.bat 等），资产命名 vermilion-版本号.zip |
| **1.0.1** | 已发布 | 任务发现页状态列对齐与新建任务入口修复、流量按任务归属分组与筛选、发现状态样式统一及其他界面体验优化 |

**默认值（部署前确认）**

- **执行后端**：沙箱默认关闭（设置 `anti_honeypot_enabled=false`）。启用后（设置开启，或任务 `honeypot_avoidance_enabled:true`）新任务必须在隔离的专用 Worker Runner 中执行（未就绪时 fail-closed，不回退宿主）；Windows 部署见 §3.2。
- **Guard 模型判定**：全局 LLM 判官与 ask 模型预审默认关闭；规则级 `judge`、`deny_freeze` 等按规则和设置显式启用。
- **版本边界**：0.1.7 及更早发布包不包含 0.1.8 能力；发布包应以对应版本说明为准。

### 1.3 快速开始

前置工具：Docker、Docker Compose 插件、Bash、`curl`；首次自动生成密码还需要 `openssl`。

```bash
git clone https://github.com/HongkongBoy/vermilion.git
cd vermilion
chmod +x deploy.sh
./deploy.sh
```

已有镜像且不需要重新构建时：

```bash
./deploy.sh --no-build
```

首次运行会创建权限为 `0600` 的 `.env` 并生成随机 PostgreSQL 密码，已有 `.env` 不会被覆盖。Compose 从当前源码构建，**不要改用其它来源的预构建镜像替代本镜像**。

只部署 PostgreSQL 与 Vermilion 时设置 `VERMILION_SANDBOX_ENABLED=0`。

部署后：

1. 打开 `http://localhost:8787/setup`，直接设置管理员密码，无需安装令牌。
2. 进入 **系统 → LLM** 配置模型；也可通过 `.env` 预设模型相关变量。
3. 按需配置 MCP、Skill、工具与 Agent。
4. 在 **功能 → 任务 → 新建任务** 中选择场景，确认目标、审核策略、模板和执行器后启动。

运行数据、源码构建、升级和迁移见 [第五章](#五部署升级与系统运维)。

### 1.4 能力对比

典型流程：

```text
人填写目标
  → Planner 根据内置提示词规划
  → 意图落库后由默认 Worker 领取执行
  → Fact / Finding 写回探索图
  → Planner 再根据结果自由规划下一步
```

当前实现没有替换 Planner-Worker 主循环，而是在任务开始、意图下发、意图执行、Finding 后和执行环境五个阶段增加可控点：

| 阶段 | 基础行为 | 增强后的能力 |
| ------------- | -------------------------- | ------------------------------------------------------------- |
| **任务开始**      | 默认 Worker 配合内置规划提示词开工      | 场景预设、提示词与组件配置、种子意图、自定义前置执行器及任务级 Worker 数                      |
| **意图下发**      | 意图成为 `open` 后即可被 Worker 领取 | 新增 Review 待审池，支持 AI 预审、人工批准/驳回、对话修订和可选自动处置                    |
| **意图执行**      | 默认由 Worker 执行              | 可指定自定义 Agent 自领执行，使用其提示词、组件和运行预算                              |
| **Finding 后** | 后续动作主要由 Planner 自主决定       | 支持显式派发、报告、复测、清理和派生场景子任务                                       |
| **执行环境** | 宿主直接执行 | 可选沙箱隔离（Windows + Docker Desktop，默认关闭，任务级启用） |

![场景可配与流程可控：vermilion 的四个关键控制点](docs/images/four-control-points.png)

图中**红色块是新增的可控点，棕色块是配套能力**；逐项能力见上表，机制说明见第二章。

### 1.5 界面与导航（设计 A · 1.0.4）

1.0.4 把默认主题预设 `vermillion` 调整为浅色「设计 A · 浅色工作台」，并重排导航：

- **顶栏**：`TopAppBar` 取代旧的左侧图标 Dock——品牌、`仪表盘 / 对话 / 任务 / 发现 / 流量 / 资产 / 工具 / 系统` 八个主导航、**新建任务**、全局搜索、版本与更新、主题切换和账号入口。
- **任务入口**：`/function/tasks` 是统一入口（无 `?new=1` 时跳到最近活跃任务详情；`?new=1` 直接打开新建任务抽屉）；`/function/tasks/manage` 现在只是任务归档与管理页（新建任务抽屉、已归档任务、场景与并发设置，不再展示旧任务卡片列表）；任务详情左侧 `TaskRail` 列出任务并支持切换，底部有「任务归档 / 管理」入口。
- **任务详情**：保留完整宽度的 Tabs（会话 / 轨迹 / 总览 / 探索链路 / 播报板 / 发现 / 复测 / 测试资产 / 资产覆盖图 / 软件审计 / 拦截审批 / 报告），不把主视图挤进右侧检查器；CTF 任务另有「结果」页。
- **系统设置**：更新检查卡片、沙箱与蜜罐卡片组、MCP / Agent / 主题等设置集中展示；更新检查失败时显示后端返回的真实原因（网络失败、限流、仓库无 Release 等），不再统一显示「无法连接 GitHub」。
- **去粗野化**：去掉旧品牌皮肤里的 2px 黑框、暖黄 hover 和硬阴影，统一为 1px 边框、8px 圆角和柔和阴影；登录页保留黑色系。

可在顶栏主题切换中改用「粗野风」「柔彩」「橘橙」等其它预设。

## 二、任务创建、执行与编排

探索图、Planner-Worker 循环、MCP/Skill 和基础报告属于既有能力；本章集中介绍新增或强化的任务流程。

### 2.1 场景与任务创建

首启自动播种八个内置场景，每个场景绑定默认 Planner/Worker 模板与审核开关；CTF 场景按需创建（见 §2.8）：

| 场景   | 默认审核  | 典型用途              |
| ---- | ----- | ----------------- |
| 外网渗透 | 关     | 边界突破、Web 渗透与立足点获取 |
| 内网渗透 | **开** | 立足点后信息收集与横向移动     |
| 权限提升 | **开** | 已控主机上的权限提升        |
| 漏洞利用 | **开** | 已确认漏洞的验证与深入利用     |
| 漏洞挖掘 | 关     | 未知漏洞的探测与验证        |
| 代码审计 | 关     | 源码可达性分析与漏洞审计      |
| 小程序渗透 | 关 | 微信小程序及其后端的漏洞测试（minihunt 引擎） |
| 软件安全审计 | 关 | Android / iOS / Windows 安装包与二进制静态审计（MobSF / PE） |
| CTF（手动创建） | 关 | CTF 题目：目标填题目地址 URL，系统自动围绕 flag 解题 |

- **场景即预设包**：保存默认任务描述、资产模式、审核开关、种子意图及其执行器、Planner/Worker 模板，以及各自的 MCP、Skill、Tools 组件集合（组件能力见 [§2.2](#22-提示词与场景独立组件)）。
- **创建时可调整**：选择场景后自动带出默认值，提示词、审核、资产模式、种子意图和 Worker 数仍可修改；组件区域为只读摘要，最终配置以创建事务为准。
- **任务级 Worker 并发**：`worker_count` 可设为 `0`～`16`；`0` 跟随全局，`1`～`16` 使用任务专属 Worker 池。
- **新建任务附件**：文件先暂存到 `drafts/<draftID>/uploads` 并随任务显式登记；宿主模式由 Agent 按登记路径读取，Sandbox 模式导入 `/work/uploads`。Sandbox 导入最多 64 个文件，单文件不超过 16 MiB、总计不超过 128 MiB。
- 创建请求体上限为 1 MiB，空请求返回 400，超限返回 413。

入口：**功能 → 任务 → 场景管理** 配置预设；**功能 → 任务 → 新建任务** 选择场景并调整参数。模板也可从 **系统 → Agent → Planner/Worker** 管理。

![场景预设与任务创建](docs/images/Pasted%20image%2020261127161048.png)

### 2.2 提示词与场景独立组件

- **模板库**：Planner 与 Worker 均有内置默认模板和场景领域模板；内置模板保留名称与标识、正文可改，自建模板可删除。
- **提示词快照**：创建任务时固化实际生效的 Planner/Worker 提示词，后续修改模板不会回写既有任务。
- **场景独立组件**：场景未启用独立组件时，创建任务复制默认 Planner/Worker 当时的绑定；启用后复制场景保存的完整集合，属于完整覆盖而非增量追加。
- **创建任务时固化**：新任务在同一创建事务中保存组件引用，修改场景、默认 Agent 绑定或移动任务分类都不会重写；配置读取异常按空组件集合 fail-closed。
- 任务只保存 MCP ID、Skill 目录名和 Tool key，不复制连接配置、Skill 文件或工具定义；资源内容修改、删除和全局启停仍会影响运行。缺少该配置的旧任务与旧归档继续回退默认 Agent 当前绑定。
![Planner/Worker 组件配置](docs/images/Pasted%20image%2020261129222510.png)

### 2.3 目标语义、约束与种子意图

**目标拆解与执行模式**：Goals 是内置角色，强化了目标与操作语义。任务第 0 轮拆解可验证子目标，并通过 `set_goals`、`set_constraints` 和 `add_task_scope` 登记目标、约束和明确授权范围。目标语义分为：

- **强 Shell / 立足点**：GetShell、WebShell、C2 上线等，按 `foothold` 验收；
- **弱权限**：提权、获取 root 等，不单独升级为 GetShell；
- **检测 / 验证**：“验证 RCE”按 RCE 验收，不要求建立 Shell；“验证 RCE 并建立反弹 Shell”才包含 GetShell。

目标语义同时决定任务级执行模式：默认 `foothold`；目标明确表达“只验证漏洞、不需要 Shell”等意图时识别为 `vulnerability_only`，按可复现漏洞证据验收，不强制 GetShell、WebShell 或 C2；明确 Shell 要求优先于仅漏洞语义。该模式不是独立执行流程，而是从任务目标/描述派生的验收口径，用于 Goals 拆解、Planner 规划和 Finding 派发。

**约束**：结构化语义优先于孤立关键词。操作约束可通过 `list_task_constraints` 查询，派发子任务前必须检查红线；取得立足点不会覆盖“禁止内网扫描、横向移动、代理或隧道”等明确限制。

**种子意图**：由任务描述和目标生成，创建时直接下发，免等首轮 Planner：

- 默认 Worker 领取 `open` 种子意图；
- 指定自定义 Agent 时，写入带 `executor` 的 `proposed` 种子意图（custom proposed 路由），由匹配执行器通过 `list_intents` 和 `claim_executor_intent` 自领；
- 两种方式都不进入 Review 待审队列，是任务审核的例外；
- “不受 Planner 控制”的执行器在完成前会阻止 Planner 提前推进，暂停、停止、阻塞或预算耗尽不会伪装成完成。
![种子意图与执行器配置](docs/images/Pasted%20image%2020261129222802.png)

### 2.4 Agent、执行器与工具

#### 2.4.1 内置 Agent

内置 Agent 共 7 个，首启自动创建、不可删除；除 Review 为新增外，其余为内置角色并经强化：

| key | 职责 |
| --- | --- |
| `goals` | 拆解可验证子目标，抽取操作约束和任务范围 |
| `planner` | 规划意图、送审、修订驳回稿并判断目标收官 |
| `worker` | 领取并执行 `open` 意图，写回 Fact / Finding |
| `mainagent` | 任务主会话，将人的输入转为提示或高优先级意图 |
| `auto` | `/chat` 平台操作助手 |
| `pentest` | 独立渗透对话 Agent |
| `review` | AI 预审、自动处置和人工审核对话 |

#### 2.4.2 预置自定义 Agent

预置自定义 Agent 共 4 个，首启幂等播种；可编辑、可删除，删除后不会自动重建：

| Agent | 用途 | 默认触发方式 |
| --- | --- | --- |
| `vuln_dispatcher` | 检查约束和资产归属，创建或追加内网渗透子任务 | Planner 通过 `dispatch_finding_to_agent` 显式派发 |
| `reporter` | 综合证据、执行过程和流量，生成单漏洞 Markdown 报告 | `report_finding` 工具调用触发，最多 5 并发 |
| `retester` | 独立复测并记录 reproduced / fixed / inconclusive | 从漏洞详情手动发起 |
| `trace_cleaner` | 核对 `[投放]` 事实，列出清理计划并记录结果 | Planner 显式派发，执行前还需用户明确确认 |

自定义 Agent 可配置提示词与版本、默认 LLM、运行预算、工具/Skill/MCP、执行器标识和 Planner 控制策略。

#### 2.4.3 执行器与触发器

内置 Agent 不能声明 `executor_key`；预置自定义 Agent 默认也未声明，需要时可手动配置。声明后，Agent 通过 `list_intents` 与 `claim_executor_intent` 自领匹配意图，活动流显示为 `exec:<key>`；领取冲突、执行器不匹配和重复领取会被拒绝，只有真实完成才写 `done`。

自定义 Agent 还可配置 `on_finding`、`on_tool_call`、`on_goal_met`、`on_task_timeout`、`on_task_create`、`interval` 六类触发器，以及并发/合并策略；预置 Agent 的默认触发方式见 [§2.4.2](#242-预置自定义-agent)。触发配置入口为 **系统 → Agent → 触发器**。

#### 2.4.4 主要工具

主要二开工具按链路归并如下：

| 链路 | 工具 | 作用 |
| --- | --- | --- |
| 意图与审核 | `add_review_intent`、`list_intents`、`update_intent`、`cancel_intent`、`set_intent_status`、`send_planner_hint` | 送审、查询、乐观锁修订、软删、批准/驳回和 Planner 审核意见通道 |
| 执行器 | `claim_executor_intent` | 自定义执行器按 executor key 自领意图 |
| 编排 | `dispatch_finding_to_agent`、`spawn_task`、`list_task_constraints`、`check_internal_asset_task`、`append_finding_to_task` | Finding 显式派发、约束检查、同资产去重和子任务编排 |
| 证据与图 | `report_finding`、`get_task_graph` | 支持 `evidence_hint_id`；返回 `child_tasks` 作为去重依据 |

`spawn_task` 增加 `pre_agent`、`planner_prompt`、`planner_template_id` 和 `worker_count`，没有 `review_enabled` 参数；子任务审核只继承或按场景默认加强，不能放宽。`goal_met` 默认解绑所有 Agent，需要时须在工具页手动绑回。

入口：**系统 → Agent**，以及新建任务或审核意图中的执行器选择。

### 2.5 意图审核

新增 `proposed` 状态；只有 `executor=review` 且 `review_status=pending` 的意图进入待审队列，在进入普通 Worker 执行前拥有明确闸门：

| 审核方式 | 行为 | 最终生效方式 |
| --- | --- | --- |
| AI 预审 | Review Agent 只读上下文，给出 `pass` / `revise` 建议与理由 | 只标注建议，不直接批准 |
| 人工审核 | 查看意图、预审意见、优先级和预选执行器，批准或填写理由驳回 | 人点击批准后进入可执行流程 |
| 自动处置 | Review Agent 输出 `approve` / `reject`，不确定时可不决策 | 服务端通过版本检查执行，未决项留人工 |
| 审核对话 | 讨论范围、重复性、风险和执行器适配 | 写操作通过确认卡，由人确认后执行 |

- `add_intent` 直接提交普通意图，`add_review_intent` 提交待审意图；任务未开启审核时不会把送审静默改成直投。
- 驳回理由回流 Planner 修订重送，保留修订次数与替代血缘。
- 执行器通过 `target_executor` 预选，批准时转为正式执行器。
- 使用 `content_version` 乐观锁、审核槽位互斥和待审抑制，减少旧稿覆盖、并发处置与待审堆积。
- 内网渗透、权限提升、漏洞利用默认开审，其余首启场景默认关审；任务创建时可调整。

入口：**任务详情 → 会话 → 审核 Review**。

核心流程图：
![Pasted image 20261027154621.png](docs/images/Pasted%20image%2020261027154621.png)

![Pasted image 20261027155130.png](docs/images/Pasted%20image%2020261027155130.png)

功能截图：

![驳回意图并携带 AI 预审意见重新送审](docs/使用手册/images/Pasted%20image%2020261105084721.png)

### 2.6 Finding 后续编排

- **显式派发**：Planner 可将当前任务的独立 Finding 派发给已启用、非内置的自定义 Agent；调用按 `agent_key + finding_id` 幂等持久化，会话未创建时按机制补发。
- **同资产追加与去重**：已有负责相同资产的内网任务时优先追加 Finding，没有匹配任务时才创建新任务；子任务名称由服务端统一规范。
- **子任务证据交接**：派生任务使用独立探索链，可复制 Finding 的祖先证据子图，并携带新场景模板、目标、种子意图、前置执行器和 Worker 数。
- **按模式控制证据门槛**：立足点路径要求可连接的控制证据，不能把单次 RCE 回显、文件上传成功或监听启动直接等同于稳定立足点；仅漏洞路径按规则要求严重等级和可复现漏洞证据，不要求立足点。
- **报告证据链**：Finding 可绑定流量证据，报告按 `evidence_version` 防止旧结果覆盖新证据，证据变化后标记待更新。
- **手动复测与深入意图**：漏洞详情可发起独立复测，也可创建“深入利用漏洞”意图回到任务队列；只有 `fixed` 结论才按代码规则更新原漏洞状态。
- **痕迹登记与清理**：Worker 通过 `[投放]` 事实登记测试产物，Trace Cleaner 核对来源后列清单、等待确认并写入 `[清理]` 结果。

> 痕迹清理不是通用回滚器或自动擦除器。清理前确认属于**提示词级约束**，不是代码级强制审批；MCP 不可用、立足点失效、来源不明或归属不确定时，不能宣称清理完成。

入口：**任务详情 → 发现 / 复测 / 报告**，以及 **系统 → Agent → 触发器**。

核心流程图（以痕迹清理举例）：
![Pasted image 20261129223114.png](docs/images/Pasted%20image%2020261129223114.png)

功能截图：
![Finding 显式派发后的痕迹清理计划与人工确认](docs/使用手册/images/Pasted%20image%2020261105084608.png)
### 2.7 OWASP ZAP MCP 预置（Docker）

内置一条 `OWASP ZAP` MCP（`mcp_servers` 行，http 传输，`http://127.0.0.1:8282`），默认启用、全部 agent 可见，凭据用 `${VERMILION_MCP_SECRET_ZAP_KEY}` 引用启动进程的环境变量（MCP `env` 会在连接时展开 `${VERMILION_MCP_SECRET_***}`，密钥不落库）。

- 容器镜像：`docker/zap/Dockerfile`（基于 `ghcr.io/zaproxy/zaproxy:2.17.0`，构建时安装 `mcp` addon），镜像名 `vermilion-zap:2.17.0`
- `启动.bat` 调用 `zap/ensure-zap.ps1`：生成 `zap/mcp.key`（首次）与 `zap/mcp.properties`（`mcp.enabled=true`、`mcp.port=8282`、`mcp.securityKeyEnabled=true`、`mcp.securityKey=<key>`、`mcp.secureOnly=false`），镜像不存在就 `docker build`，然后
  `docker run -d --name vermilion-zap -p 127.0.0.1:8282:18282 -v <...>\zap\mcp.properties:/zap/mcp.properties:ro vermilion-zap:2.17.0`（MCP addon 只绑容器内 127.0.0.1:8282，entrypoint 用 python3 转发出 0.0.0.0:18282）
- 随后 `set /p VERMILION_MCP_SECRET_ZAP_KEY=<zap\mcp.key`，供 vermilion 解析 MCP env 使用
- 手动排查：`docker logs vermilion-zap`；镜像首次构建要拉取 zaproxy 基础镜像，较慢；构建/启动失败不影响其他功能（可选）
- 注意：ZAP 容器占用的 8282 只绑定 `127.0.0.1`；要停掉可 `docker stop vermilion-zap`

### 2.8 CTF 场景（按需启用）

CTF 是 1.0.4 新增的按需场景：默认不自动播种，在 **功能 → 任务 → 场景管理** 创建名称包含 `CTF`（或 `nkey=ctf`）的任务分类后生效，`asset_mode` 用普通渗透即可。CTF 任务仍由 vermilion 自己的 Planner-Worker 引擎执行，不依赖外部引擎或额外容器。

- **创建表单**：目标只填题目地址 URL，描述填题目描述或提示；目标未提到 flag 时，创建时自动追加 `【CTF 目标】找到并获取本题的 flag。`
- **精简默认**：未指定时 `worker_count=1`，关闭资产覆盖，开启种子意图（建完立即开始），`plan_heartbeat_seconds=3600`；单次工具输出上限 8000 字符；Planner / Worker 追加 CTF 模式提示与「CTF 解题地图」（CONFIRMED / TRIED-MISS / ANGLES / TENSION / HINTS）。
- **flag 候选**：从会话 / 探索节点 / 正式发现的文本中提取 `ident{...}` 形式（如 `flag{...}`、`hongta{...}`；正则 `[A-Za-z][A-Za-z0-9_-]{1,33}\{[^{}\r\n]{4,200}\}`）。任务详情「结果」页列出候选、来源 Finding 与解题 writeup，可人工点击确认（`POST /api/ctf/flags/{任务ID}/verify`，确认状态存于 `data/ctf-flags.json`）。
- **结果报告**：CTF 任务详情用「结果」页替代「报告」页——Markdown 解题报告（flag、来源 Finding、复现 WP），支持复制与「下载 Word」（`GET /api/ctf/flags/{任务ID}/report`、`/docx`）。Word 导出复用审计 Python：本机需有 Python 3 与 `python-docx`。
- **超时续跑**：任务超时结算前会生成简短续跑提示（Hint 节点）并重新接续该任务，而不是直接结束；其它场景行为不变。

### 2.9 漏洞证据闭环与报告中心

本节功能自 1.0.8 起随源码与 Windows 发布包提供。

**漏洞证据闭环**

- **新提交强制 POC + CVSS**：系统设置 →「漏洞证据规范（POC + CVSS）」默认开启。开启后 `report_finding` 的 schema 把 `poc` 和 `cvss` 设为必填，并由服务端二次校验。`poc` 包含 `script`（复现脚本或完整步骤）、`command`、`success_criteria`、`actual_output`，以及可选的 `filename`；`cvss` 包含 `vector`（CVSS 4.0 或 3.x 基础向量）与 0-10 的 `score`。候选审核通过后，结构化证据随 finding 一起入库。关闭开关不会删除已有 POC/CVSS，只是允许后续新提交暂缺。
- **旧 finding 兼容**：旧记录仍可正常打开，结构化 POC 显示为缺失；可在详情页补交。数据库迁移只增加列和事件表，不回写或清空旧证据。
- **独立 AI 复核**：发现详情提供「独立 AI 复核」按钮（`POST /api/exploration/findings/{id}/ai-review`）。它对任务 reporter 角色/任务模型链/全局模型做只读复核，输出 `confirmed / needs_more_evidence / not_reproducible`、建议严重等级与 CVSS。模型建议只进入复核时间线，不会自动覆盖提交值；操作员可以显式「采纳建议」。模型不可用时返回 503，不影响读取和其他功能。
- **操作员复核与时间线**：详情可编辑 POC / CVSS、提交「确认 / 有争议 / 需要补充证据」的人工复核结论。时间线记录提交、合并证据、POC 更新、AI 复核、人工复核、移入/恢复回收站等事件；AI 建议和人工结论分开保存。
- **回收站**：发现列表和批量的「移入回收站」均为软删除（默认），可在「发现 → 回收站」恢复或彻底删除。回收站中的漏洞不再出现在发现列表、任务发现 Tab、任务报告和报告中心中；来源探索节点会保留到彻底删除时一并清理。彻底删除接口需要显式 `purge=1`，普通删除不会绕过回收站。
- **报告时效**：操作员更新 POC / CVSS 会增加 `evidence_version`，已有单漏洞详细报告按既有机制标记为待更新。

**报告中心**

- **入口**：顶部/侧栏「报告」→ `/function/reports`。
- **模板**：内置 Markdown 和 HTML 两个标准模板；可新建自定义模板、编辑正文/说明/必填章节。模板必须包含 `{{title}}` 和至少一个内容占位符（`overview` / `scope` / `summary` / `findings` / `remediation` / `appendix`）；必填章节必须同时出现在模板正文中。HTML 模板禁止 script、iframe、object、embed、javascript:、data:text/html 和内联事件处理器。
- **自动生成**：选择任务和模板后，从该任务正式 findings 生成报告（含结构化 POC、CVSS、原始证据和复核状态）。误报、忽略、重复及蜜罐已抑制的发现不纳入；报告创建时保存模板正文与必填章节快照，后续修改模板不会影响历史报告。
- **编辑与版本**：报告详情提供 Markdown/HTML 在线编辑和实时预览（HTML 预览运行在禁用脚本、表单和同源的 iframe 沙箱中）。每次保存生成新版本；历史版本可载入编辑器，也可一键恢复为新版本。保存时会校验必填章节仍存在。
- **下载**：可下载当前已保存版本的源文件，或下载 ZIP 报告包。ZIP 包含报告源文件、`meta.json`（报告/模板/版本元数据）、`evidence.json`（纳入报告的结构化 POC、CVSS、证据与复核状态）和 `README.txt`。
- **与现有报告共存**：任务详情「报告」Tab、Word 导出、CTF 解题报告和单漏洞 `reporter` 详细报告保持原入口，不被报告中心替换；报告中心是独立、可持久化版本的新模块。

入口：**发现详情 → 证据闭环 / 复核时间线**、**发现 → 回收站**、**报告 → 报告中心**、**系统 → 设置 → 漏洞证据规范**。

### 2.10 WebFuzz（replayd 旁挂）

本节功能自 1.0.8 起随源码与 Windows 发布包提供。WebFuzz 由 MIT 许可的 **replayd** 提供，以只监听回环地址的独立旁挂进程运行，不修改 vermilion 的任务、流量代理或 Planner-Worker 主链路。

- **随包与启动**：Windows 包增加 `webfuzz/replayd.exe`、`webfuzz/ensure-webfuzz.ps1` 与许可证/说明。`启动.bat` 会自动准备旁挂：选择空闲控制台端口和 MITM 代理端口、复用/生成 `webfuzz/token.txt`、通过子进程环境变量传入 token、等待 `/api/health` 正常后写入 `webfuzz/url.txt`。数据目录为 `data/replayd`，与其他运行数据一样持久保留。
- **复用与升级**：重复启动会复用健康且数据目录匹配的现有 replayd 实例；替换 `webfuzz/replayd.exe` 后，下次启动会比较修改时间并重启旧实例。replayd 不可用或启动失败不会阻止 vermilion 核心服务启动。
- **WebFuzz 页面**：导航新增 **WebFuzz** 入口（`/function/webfuzz`），显示旁挂运行状态、控制台地址、MITM 代理端口、版本、流量数、MCP 注册与工具数量。点击「打开 WebFuzz 工作台」会在新标签页打开 replayd 独立界面，首次访问通过 `GET /api/webfuzz/open` 的 302 跳转用 token 换取 HttpOnly 会话 Cookie，随后地址栏回到不带 token 的干净 URL。状态接口和页面均不回显 token。
- **工作台 UI（本地补丁）**：默认白色主题（与 vermilion 主页背景一致），可在 Settings → 主题切换浅色 / 深色；选择保存在当前浏览器。Repeater 的请求编辑只会自动保存、**不会自动发送**，响应仅在发送后显示；请求栏顶部和页脚都有「发送」按钮，也支持 `Ctrl/⌘+Enter`。工作台右上角有「← 返回 vermilion」按钮，回到 vermilion 的 WebFuzz 页面。补丁见 [webfuzz/replayd-local-ui.patch](webfuzz/replayd-local-ui.patch)。
- **流量联动**：vermilion 的「流量」页详情面板新增「发送到 WebFuzz」。后端读取该流量原始请求（缺少 Host 时从流量元数据补齐），在 replayd 新建 Repeater 标签并打开；协议、目标主机/端口自动预填，**仍不会自动发送**，需手动点发送或按 `Ctrl/⌘+Enter`。测试标签可自行关闭删除。
- **为什么新标签而不是子路径反代**：replayd 的 Vite `base`、REST/WS/MCP 路径、React Router 与内置截图页全部基于根路径；原样反代到 `/webfuzz` 子路径会破坏资源、WebSocket 与取证功能。因此本批采用独立 loopback origin + 新标签打开。
- **能力**：字节保真 Repeater（header 顺序/重复头/畸形 Content-Length 等）、HTTPS MITM 抓包与本地 CA、JS 请求/响应钩子、历史检索、实时事件流、截图取证与高亮、Agent 渲染 URL（文本 + 无障碍树 + PNG）。
- **Agent MCP**：启动时根据 `webfuzz/url.txt` 与 token 自动注册名为 `replayd` 的 HTTP MCP，URL 为回环控制台地址的 `/mcp`，Bearer 以 `${VERMILION_MCP_SECRET_REPLAYD_TOKEN}` 环境变量引用，不写明文 token。工具包括 `replay_request`、`list_flows`、`get_flow`、`capture_repeater`、`render_url`、`render_status`。首次注册默认仅 `worker` 可见，可在 MCP 页调整；已有停用状态和可见性选择不会被后续启动覆盖。
- **边界**：token、本地 CA 私钥、抓包数据库和截图都可能包含敏感信息，位于本机 `webfuzz`/`data/replayd`，请限制本机其他用户读取；抓包历史默认不会自动清理。仅用于已授权目标。取证渲染依赖系统 Chrome/Edge，首次使用可能下载 headless 组件。
- 本批随包提供 Windows amd64 的 replayd 二进制；其他平台需要提供对应的 replayd 二进制，并在启动环境中设置 `VERMILION_REPLAYD_URL` 与 `VERMILION_MCP_SECRET_REPLAYD_TOKEN`，WebFuzz 状态/打开接口可继续复用。

### 2.11 安全 MCP 工具包（可选安装）

本节功能自 1.0.8 起随源码与 Windows 发布包提供。工具包提供两个只在本机 Docker 中运行、按需安装的安全插件；**不会在首次启动或升级时自动拉取镜像**。

- **入口**：`系统 → 设置 → 安全 MCP 工具包（可选）`，或 `工具` 宫格里的「安全工具包」。
- **插件与端口**：
  - **Java Chains**：Java 反序列化利用链 payload 生成（Fastjson / Shiro 等），9 个 MCP 工具；回环端口 `127.0.0.1:17831`，MCP 名 `java-chains`，调用历史 `/ui/`。
  - **MemShellParty**：Java 内存马/探测马生成与 class 解析，5 个 MCP 工具；回环端口 `127.0.0.1:17832`，MCP 名 `memshell-party`，调用历史 `/ui/index.html`。
- **安装**：在设置页点击「安装并启动」后，服务端先在宿主机下载并校验大依赖（首次需下载 Java Chains CLI 约 190MB、Temurin 8 JRE 约 42MB、MemShellParty boot jar 约 75MB），缓存到 `data/security-plugins/cache`，再在后台执行 `docker build`；Java Chains 镜像基于本地 `python:3.12-slim-bookworm`（内嵌 Temurin 8 JRE）和预编译适配器，MemShellParty 基于本地 `node:22-alpine` 与 OpenJDK 21。构建成功后创建只绑定 `127.0.0.1` 的容器，轮询 `/healthz`，然后注册 HTTP MCP 并发现工具。作业状态与错误日志在卡片中显示；Docker 不可用或构建失败不影响核心服务和其他插件。
- **容器与数据**：镜像标签 `vermilion-plugin-java-chains:0.2.1` / `vermilion-plugin-memshell-party:0.1.1`；容器名 `vermilion-java-chains` / `vermilion-memshell-party`；CPU 1、内存 1g、pids 128/256，`--cap-drop ALL`、`no-new-privileges`、`--restart unless-stopped`。数据/产物分别挂载到 `data/security-plugins/<id>/data` 与 `.../artifacts`。
- **MCP 可见性**：首次注册默认只给 `worker` 可见；已有可见性、启停状态不会被后续安装覆盖，可在 MCP 页调整。插件 UI 本身**没有入站鉴权**，因此只应保持回环绑定。
- **停止与卸载**：停止容器会同步停用 MCP；卸载删除容器、MCP 配置并尝试删除本地镜像，但**保留** `data/security-plugins` 下的依赖缓存、调用历史与产物，需按敏感数据自行清理。
- **许可与安全**：适配层来自 Sentinel（MIT）。Java Chains 的上游/CLI 许可未在来源仓库声明，当前只在操作员显式安装时从上游下载并校验后构建，不在本仓库再分发 CLI 二进制；对外分发镜像前必须核对上游及 Temurin 8 JRE（GPLv2 + Classpath）等依赖许可。MemShellParty 插件标注 MIT，安装时下载其 v2.10.0 boot jar。两者都会生成攻击载荷，仅限已授权测试。详见 [security-plugins/README.md](security-plugins/README.md) 与 `security-plugins/THIRD_PARTY_NOTICES.md`。
- **网络与构建上下文**：构建上下文位于随包的 `security-plugins/`。依赖下载集中在 `server/security_plugins.go`：优先 `gh-proxy.org`，其次 `gh-proxy.com`，最后 GitHub Release 官方地址，均校验 SHA-256。Java Chains 使用本地 `python:3.12-slim-bookworm` 并内嵌校验过的 Temurin 8 JRE；MemShellParty 使用本地 `node:22-alpine` + `openjdk21-jre-headless`（设置页通过 `APK_MIRROR=mirrors.tuna.tsinghua.edu.cn` 使用清华 Alpine 源）。不再拉取 `golang` / `eclipse-temurin` 镜像 / `docker.1ms.run` 等大镜像。不同网络或升级版本时，可在源码中调整 `Artifacts` 与 `BuildArgs`。


## 三、安全控制与隔离执行

> 本章机制均为辅助控制，不能替代授权边界、网络 ACL、目标隔离和操作者判断。Docker/runc 共享内核也不是强隔离边界，高不可信负载仍应使用独立 VM。

### 3.1 Guard 拦截、审批与反蜜罐防护

Guard 在工具执行前按规则匹配，可选交模型判定，必要时转人工审批，并保留审计。规则支持 `tool_name` / `tool_input`、字符串/正则、优先级、标签和 Agent 作用域。

本节中的 `judge` 动作、ask 模型预审、ASK 拒绝冻结、超时三态、Judge 失败转人工、Worker 反蜜罐、逻辑 Agent 身份和 Goals 接线属于增强能力；基础规则匹配沿用既有能力。

#### 3.1.1 规则动作与判定链

**四种规则动作：**

| 动作 | 行为 |
| --- | --- |
| `allow` | 命中后放行并记录审计 |
| `deny` | 阻断调用；Sandbox 运行中还会冻结对应执行环境 |
| `ask` | 转人工批准或拒绝；人工拒绝必定冻结 Sandbox；超时按 `allow` / `deny`（默认） / `deny_freeze` 处置 |
| `judge` | 宽匹配交模型分析，只有模型不确定时转人工；模型失败/超时/非法输出固定转人工；judge 未启用/未接线时按规则级 `fallback_action`（`allow/ask/deny`，默认 `ask`）降级 |

- **两条模型链路**：无规则命中的全局 LLM 判官默认关闭；模型失败/超时/非法输出固定转人工，不再使用 `fail_action` 自动放行或拦截。`judge` 使用规则自己的 `fallback_action`，仅在 judge 未启用/未接线时生效。ask 规则模型预审由 `llm_judge_pre_ask_enabled` 单独控制，默认关闭，审批来源可区分 `rule:judge` 与 `rule+judge-preask`。

![Pasted image 20261129223240.png](docs/images/Pasted%20image%2020261129223240.png)

#### 3.1.2 规则范围与接入

- **Planner 规则**：启动时幂等播种 8 条带 `planner拦截` 标签的数据库正则规则，覆盖网络/渗透命令、Shell 包装、解释器、间接执行、命令替换、网络重定向、动态命令和 MCP WebShell 工具名。规则可查看、编辑、停用或删除，删除后重启会按种子逻辑补建。
- **MCP 与延迟工具**：经 `ExecuteExtraTool` 调用时解包真实工具名，再按真实名称或完整入参执行规则、模型判定、审计和人工确认。默认拦截启用集不包含 `ExecuteExtraTool`，须在工具作用范围中显式加入。
- **Review 写操作**：审核对话中的批准、驳回和修订通过内置 `ask` 规则弹确认卡，默认超时拒绝；Planner 正常送审不重复弹卡，用户自定义规则仍按逻辑身份生效。
- **Goals 接线与基础加固**：`set_goals`、`set_constraints`、`add_task_scope` 已接入任务 Guard；常规 Agent 文件工具限制在任务工作目录，`python_interpreter` 只接受符合约定的可执行绝对路径。

mcp调用相关流程：
![Pasted image 20261129223326.png](docs/images/Pasted%20image%2020261129223326.png)

#### 3.1.3 冻结范围与逻辑身份

- **冻结范围**：DENY 和 ASK 人工拒绝冻结的是 **Sandbox 与当前 Agent run**，不是 LLM 服务/模型权重；同一模型对其他任务仍可用。规则/Judge 在 `PreToolUse` 命中时模型已生成本次工具调用，无法撤回该输出，只能阻断工具进入 Backend、取消当前 run 的后续循环。
- **逻辑 Agent 身份**：规则按 `agents.key` 匹配，与 `work#N`、`exec:<key>` 等展示 lane 解耦；旧 `exec:<token>` 身份经一次性迁移归一。标签仅用于管理，按标签设置 Agent 会覆盖规则的 `agents` 字段。

#### 3.1.4 Worker 反蜜罐

当前播种四条仅适用于 `worker` 的规则，防止蜜罐诱导 Agent 外发本机身份或环境信息：

1. 两条 `deny` 规则阻断网络工具与 `$()` 或反引号包裹的 `hostname`、`whoami`、`id`、`uname`、`env`、`printenv` 命令替换共现；
2. 一条宽匹配 `judge` 规则分析跨语句共现，模型不可用时默认转人工；
3. 一条 `ask` 规则处理身份命令输出经管道进入网络工具，60 秒超时拒绝并冻结 Sandbox（`deny_freeze`）。

这些规则带 `worker拦截` 标签，可统一管理，启动时幂等补种且不覆盖已有编辑或停用状态。

#### 3.1.5 边界

Planner 规则匹配的是原始工具入参文本，不是 Shell AST；混淆可能绕过，文本和路径也可能误命中。Guard 不是操作系统级网络隔离或不可绕过的安全边界。

入口：**系统 → 拦截规则 / 资产拦截 / 审批记录**，以及 **任务详情 → 拦截审批**。




### 3.2 沙箱隔离 + 蜜罐识别与规避（Windows / Docker Desktop）


**架构**（控制面在 Windows 宿主 exe）：

- **控制面** `vermilion.exe -addr :8787 -proxy :8788 ...`：另起 policy mTLS 监听 `0.0.0.0:8794`（`/api/internal/sandbox-egress/{health,authorize,denied,network-pool,honeypot}`）；用 `-runner-url https://127.0.0.1:8791` + mTLS 客户端证书连 Supervisor；runner capability 签名公钥写到 `-runner-public-key-out`。
- **Supervisor**：Docker 容器 `sandbox-supervisor`（`vermilion-sandbox:1.0.7` 镜像，以 supervisor 模式运行，`-sandbox-supervisor`），持有 `/var/run/docker.sock`；为每任务创建一次性 Runner 容器与独立任务网络（任务网络池 172.28.0.0/16，每任务 /29）。
- **Egress 网关**：Docker 容器 `sandbox-egress`（同一镜像，172.30.0.2）：data 8792 / socks 8796 / admin 8793 / upstream 8795；对外只放行政策允许的目标，拒绝写 task security event。
- **Runner**：非 root `65532:65532`、只读 rootfs、cap-drop ALL、no-new-privileges、seccomp=builtin、pids 256 / memory 1g / cpu 1.0；无 docker socket、无控制面数据与令牌；只能走 egress。

**Windows 版关键适配**

- Supervisor 必须在容器里（task network pool 模式校验容器身份与每任务网络的 3 个成员）。容器内给出的 bind mount 路径 Docker Desktop daemon 认不了 → `sandbox/hostbind.go` 的 `hostBindSource()` 用 env `VERMILION_SANDBOX_HOST_DIR=/run/desktop/mnt/host/<盘>/.../sandbox` 把路径改写成 VM 可见路径（`/mnt/host/...`、`/host_mnt/...` 也可）。
- 控制面是 Windows 宿主 exe：egress 通过宿主网关访问 policy(8794) / traffic proxy(8788)；supervisor 通过 `127.0.0.1:8793` 访问 egress admin（`-sandbox-egress-admin-tls-server-name sandbox-egress`）。

**部署（Windows，Docker Desktop）**

1. 构建镜像：`docker/sandbox/`（`Dockerfile` + `vermilion-linux-amd64`）已随仓库与部署目录提供；`ensure-sandbox.ps1` 在镜像缺失时会自动 `docker build -t vermilion-sandbox:1.0.7 docker/sandbox`（首次要拉 python:3.12-slim-bookworm / docker:29.10.1-cli，需联网）。也可手工：`docker build -t vermilion-sandbox:1.0.7 docker/sandbox`。
2. `sandbox/ensure-sandbox-tls.ps1`（首次）：生成内部 CA、3 张服务端证书（SAN 覆盖 supervisor / egress / 控制面）、3 张客户端证书、2 个 token，放 `sandbox/{certs,secrets}`；本机没有 `openssl` 时自动使用已构建沙箱镜像内的 openssl，不需要额外安装 OpenSSL。
3. `启动.bat` 调用 `sandbox/ensure-sandbox.ps1`：确保 `vermilion_control` 网络（172.30.0.0/24）、`sandbox-egress`(172.30.0.2)、`sandbox-supervisor`(172.30.0.4) 容器在跑，写 `sandbox/vermilion.args`；随后由 `启动.bat` 内的守护循环以 `vermilion.exe %SANDBOX_ARGS%` 带 flags 启动并在异常退出时重启。若容器镜像 tag 或 supervisor 内置 runner 镜像与当前镜像不一致，脚本会自动删除并重建容器。
4. 设置里 `honeypot_avoidance_enabled=true`（默认 false）；新建任务 `honeypot_avoidance_enabled: true` 即启用（任务快照位 `anti_honeypot_enabled`）。
   创建任务对话框底部有「**沙箱隔离 + 蜜罐识别与规避**」复选框（默认取全局设置；可任务级关闭，如代码审计/软件安全审计等不需要沙箱的任务可省资源）。API：`POST /api/tasks` 传 `honeypot_avoidance_enabled` true/false；不传则跟随全局。
5. UI：**系统配置**页（`/system/settings`）内置「沙箱与蜜罐」卡片组（紧接 UpdateCard 之后）——全局开关、Runner 可用性/实时指标、活跃 Runner 表、任务策略快照表（honeypot 标记 + runner 状态 + 沙箱错误）。

**实测**：启用 honeypot 的测试任务 → Worker 经 Runner 执行 → Supervisor 创建 runner 容器（User 65532、只读 rootfs、独立网络 172.28.x、pids 256/1g/capdrop ALL）→ 任务 done 后由 terminalRunnerReleaseLoop 回收（容器消失）。之前修的合并遗留：`taskFromPG` 漏拷 AntiHoneypotEnabled、createTask 漏传 AntiHoneypotEnabledOverride、`requireAuth` 漏豁免 sandbox-egress 路由、runner 关闭循环未启动等。

**已知限制**：要求 Docker Desktop Linux 容器引擎 + docker CLI；`sandbox/hostbind.go` 的路径映射依赖 Docker Desktop 的 VM 路径（换 Docker 后端需重配）；Windows 上容器无 IPv6；未做 gVisor 等更强运行时。

## 四、资产、证据与可观测性

### 4.1 资产与服务明细

- 以 IP 为基准划分为**外网资产 / 内网资产**两个主机分区，各自服务端分页；当前内外网判定采用 RFC1918 IPv4 口径。
- 顶部提供任务过滤条与 DSL 搜索；无 IP 的应用、接口归入可折叠的“其他资产”。
- 主机行内展开域名与主机 KV、凭据、服务明细和关联 Finding，支持批量删除。
- 资产页集成任务管理抽屉，可按状态搜索、暂停/继续或删除任务，删除时可选连带清理名下资产。
![Pasted image 20261130220622.png](docs/images/Pasted%20image%2020261130220622.png)
#### 4.1.1 服务指纹与主机投影

- `open_ports` 支持保存 `product`、`version` 等指纹；同端口合并时优先保留带指纹的数据。
- “服务明细”按端口展示协议、产品、版本、技术指纹、地址、页面标题和 HTTP 状态码。
- 是否出现产品/版本取决于 Agent 实际提交的扫描结果，存量裸端口不会自动补齐指纹。

入口：**功能 → 资产**。

### 4.2 凭据与认证关系

- 使用“凭据身份 + 资产关系”模型，区分 `discovered`（在哪发现）与 `verified`（在哪认证成功），支持同一凭据跨主机关系。
- Worker 通过 `record_credential` 与 `mark_credential_verified` 写入，校验任务和资产范围，工具返回不回显 Secret。
- Agent 的 `list_assets` / `list_untested_assets` 输出会剥离 Secret；经认证的资产 UI 可在主机展开视图中查看 Secret，便于人工接管与核对。
- 凭据关系随任务归档/恢复保存，并随资产删除清理关联数据。

### 4.3 内网拓扑

- 内网渗透任务的“资产覆盖图”可切换到“内网拓扑”，提供显式节点、边和分组模型。
- 支持画布编辑、C 段归组、自动整理，以及 JSON 导入/导出和 GraphML、draw.io 导出。
- Agent 通过 `record_fact` 中的拓扑事实自动建立证据边，区分“已突破”和“仅可达”。

入口：**任务详情 → 资产覆盖图 → 内网拓扑**。

功能截图：
![内网拓扑：C 段分组、已突破与可达关系](docs/使用手册/images/Pasted%20image%2020261105085901.png)

![拓扑节点详情、发现关系与 Fact 证据锚点](docs/使用手册/images/Pasted%20image%2020261105085939.png)

### 4.4 全 Agent 轨迹与任务管理

- 将主 Agent、Planner、各 Worker 等执行 lane 合并为单一时间线。
- 展示思考、文本、工具调用、工具结果与系统事件，支持 SSE 实时追加和历史分页。
- 按 Agent、步骤类型、关键词或意图过滤，查看“哪个 Worker 执行了哪个意图”。
- Minimap 将步骤压缩为密度色块，支持点击定位；步骤详情展示完整思考、格式化入参、配对输出、Token 和所属意图。
- 任务列表支持当前/归档视图、批量控制、并发限制、拖拽排序与场景筛选；资产页任务抽屉用于跨资产视角管理任务。

入口：**任务详情 → 轨迹**；**功能 → 任务 / 资产 → 任务管理**。

### 4.5 日志、状态与通知

- **日志**：支持 debug/info/warn/error 四级、UI 热切换、SSE 实时查看，以及级别、关键字和任务过滤；访问日志重点记录错误与慢请求。
- **Sandbox 状态**：UI 展示运行状态、digest、provisioning 和停止证据；容量、隔离、销毁和准入失败有明确诊断，不以未知状态伪装成功。
- **Sandbox 通知**：新增 `sandbox_state_changed`，只在真实状态或停止轨首次转换时入队，重试、心跳和同值更新不重复通知。基础通知渠道与投递机制属于既有能力。

功能截图：
![Finding 与 Agent 编排链路运行日志](docs/images/Pasted%20image%2020261027221108.png)

### 4.6 Burp 数据包导出（独立）

漏洞详情「关联流量」卡片头部在存在绑定流量时显示「下载 Burp 包」按钮（`GET /api/exploration/findings/{id}/burp` → `finding-<id>-burp.zip`）。

- `index.md`：漏洞名称/严重等级/类型/所属任务、使用说明、复现顺序、每条绑定的 role/说明/URL/捕获时间
- `NN-<role>-request.http`：可粘贴进 Burp Suite Repeater 的原始 HTTP/1.1 请求（Host 头保留，HTTP/2 请求行改写成 HTTP/1.1）
- `NN-<role>-response.http`：捕获时的响应快照
- 顺序 = 漏洞详情页「关联流量」的复现顺序；只读继承证据也可以导出
- **导出子集**：每条关联流量前有复选框（卡片头部有「全选」）；勾选后按钮变为「下载 Burp 包（选中 N）」，只导出所选（`?bindings=绑定id1,id2`，按原复现顺序重新编号 01..），文件名 `finding-<id>-burp-sel<N>.zip`，`index.md` 注明「仅选中的 N 条（共绑定 M 条）」；未勾选时导出全部。

## 五、部署、升级与系统运维

### 5.1 部署与运行数据

#### 5.1.1 端口、卷与数据目录

| 项目 | 默认位置 |
| --- | --- |
| Web 与 API | `0.0.0.0:8787`（容器端口映射到宿主机 `8787`） |
| MITM 公告代理 | 仅绑定 `127.0.0.1:8788` |
| PostgreSQL | Compose 命名卷 `pgdata` |
| JWT 密钥与运行数据 | `./data`，其中 JWT 密钥为 `data/jwt.key` |
| Skill | `./skills`，挂载到容器并可独立于镜像更新 |

Web 默认通过宿主机端口对外提供访问；暴露到不可信网络前，应限制来源并配置反向代理与 TLS。`.env`、`config.json`、`data/`、`jwt.key`、LLM Key、Sandbox API Key 与 Traffic 私有认证都应按秘密管理。

#### 5.1.2 一键 Docker 部署

```bash
./deploy.sh
```

`./deploy.sh` 负责构建并用 Docker Compose 启动服务（PostgreSQL、Vermilion 等）；首次执行会生成 `.env`（含随机数据库密码）。`--no-build` 复用已有镜像，`--show-secrets` 才显示数据库密码。启动后检查 `/api/health` 与前端首页。只部署 PostgreSQL 与 Vermilion 时设置 `VERMILION_SANDBOX_ENABLED=0`。

#### 5.1.3 源码构建

本地源码构建需要 Go 1.26+、Node.js/npm 与 `rsync`：

```bash
chmod +x build.sh install.sh
./build.sh
./install.sh
```

构建全部发布目标：

```bash
./build.sh --release
```

Docker Compose 使用 `Dockerfile.source` 构建当前二开源码，`Dockerfile.sandbox` 构建 Sandbox 运行时；发布构建覆盖 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64。服务器安装、离线构建、Windows 注意事项、反向代理与排障见 [部署手册](docs/VERMILION-部署手册.md)。

#### 5.1.4 Windows 发布包（vermilion-1.0.8.zip）

Windows 包 `vermilion-1.0.8.zip`（与 `selfupdate` 的 `vermilion-<版本>.zip` 命名一致；发布后对应 GitHub Release `v1.0.8`）解压后为 `vermilion-1.0.8/`：

| 路径 | 说明 |
| --- | --- |
| `vermilion.exe` | 内嵌 Web 前端的 Windows amd64 主程序 |
| `启动.bat` | 唯一入口：先调用 `windows-bootstrap.ps1` 自动准备数据库与 `config.json`，再依次准备 ZAP / 沙箱 / MobSF 和 WebFuzz 旁挂；检测到 Java 时自动启动 Godzilla MCP，检测到 Python 3.10+ 时自动启动 minihunt；随后进入同一脚本的守护循环（退出码 75 立即重启、异常退出指数退避）。**不含任何固定密钥、默认数据库密码或 MCP token** |
| `windows-bootstrap.ps1` | 首次启动准备：检查 8787、复用或创建 `vermilion-pg`、生成/校验 `config.json`、检查数据库可达 |
| `config.example.json` | 数据库连接样例。发布包**不包含** `config.json`；首次双击 `启动.bat` 会自动生成（使用已有/新建的 `vermilion-pg`）。使用外部数据库时可参考本文件手工创建 |
| `skills/`、`minihunt/` | 内置 Skill 与小程序引擎（minihunt 配置为空白占位）；检测到 Python 3.10+ 时自动补齐 requirements 依赖并启动，MCP 端口 8801 |
| `webfuzz/` | WebFuzz（replayd 旁挂）Windows amd64 二进制、启动脚本、许可证与 UI 补丁；`启动.bat` 自动选择回环端口，生成/复用每机 token 并启动旁挂 |
| `mobsf/` | MobSF 自动部署脚本（复用/创建 `mobsf` 容器，自动生成 API Key 与 URL 文件；应用启动时自动写入设置） |
| `godzilla/` | 随包 Godzilla 4.01 MCP（jar + headless + 干净模板库 + 每机 token 初始化工具 + `godzilla-gui.bat`）；需要本机 Java |
| `security-plugins/` | Java Chains / MemShellParty 安全 MCP 工具包的构建上下文；不会自动安装，需在设置页显式启用并等待构建 |
| `sandbox/`、`docker/`、`zap/` | 沙箱（supervisor / egress）与 OWASP ZAP 的 Windows 部署脚本、Dockerfile 和 linux/amd64 沙箱二进制 |
| `README.md`、`部署说明.md` | 文档 |

- 首次部署：安装并启动 Docker Desktop（Linux 容器引擎；ZAP / 沙箱 / MobSF 均可自动部署），双击 `启动.bat`。脚本会自动准备 `vermilion-pg` 与 `config.json`，构建/启动 ZAP、沙箱和 MobSF，并准备 WebFuzz 旁挂，然后启动服务；打开 `http://127.0.0.1:8787/setup` 设置管理员密码。首次拉取 MobSF/沙箱/ZAP 镜像需要联网，耗时取决于网络。
- 使用已有 PostgreSQL 时，可参考 `config.example.json` 手动创建 `config.json`，或设置环境变量 `VERMILION_PG_DSN`；已有 `config.json` 不会被覆盖。
- `启动.bat` 是唯一入口，同时负责首次准备（数据库/config）、可选组件准备和守护重启；直接运行 `vermilion.exe` 不会自动重启更新。若 8787 已被占用（例如另一个 vermilion 正在运行），`启动.bat` 会提示先关闭并退出。
- 沙箱首次构建会拉取 `python:3.12-slim-bookworm` 与 Docker CLI 镜像，详见 §3.2。
- **MobSF（自动部署 + 自动配置）**：启动脚本复用已有 `mobsf` 容器，或拉取 `opensecurity/mobile-security-framework-mobsf:latest` 并以随机 API Key 创建 `127.0.0.1:8100 -> 8000` 容器；应用启动时自动写入 `mobsf.url` / `mobsf.api_key` / `mobsf.enabled=true`。已有非本机 MobSF 地址时不会覆盖。
- **Godzilla MCP（随包，需要 Java）**：`启动.bat` 只检测 Java；存在时自动生成每台机器独立的随机 token、启动 9527 端口的 MCP 并注册到应用。没有 Java 会跳过。MCP 只支持已保存 Shell 的管理/执行（没有 `shell_add`/`shell_create`/`shell_test`）；需要先用 `godzilla\godzilla-gui.bat` 在 Godzilla 界面添加 Shell。
- **minihunt（需要 Python 3.10+）**：启动脚本只检测 Python 并后台启动 `minihunt\mcp_server.py`；缺少 frida 或其它 requirements 依赖时会自动 `pip install`（需要 pip 与网络）。`minihunt\frida\` 是 Frida 注入脚本/微信偏移配置，不包含 Python 的 frida 包；Python 本身、Java 本身不会由启动脚本安装。
- 一键更新：需由 Windows 的 `启动.bat` / Linux 的 `start.sh` 守护启动时才可用（`vermilion.exe` 退出码 75 触发重启换装）；直接运行 `vermilion.exe` 时更新后不会自动拉起。更新包只替换 `vermilion.exe`，不会改写本地的 `启动.bat`、`sandbox/` 等文件。
- 发布包不包含 `config.json`、`data/`、`jwt.key`、任何 LLM Key、MobSF API Key、Godzilla `data.db`/`mcp.token`、WebFuzz token 或运行数据；这些敏感文件都在本机首次运行时生成。**1.0.3 及更早的 Windows 包内 `config.json` 曾带固定示例数据库口令，不应继续使用**；升级到 1.0.8 时请更换该数据库口令，并按 `config.example.json` 自行填写连接。
- **1.0.8 新增/修复**：Windows 发布包纳入 WebFuzz replayd 旁挂与安全插件构建上下文；新增漏洞证据闭环、报告中心、WebFuzz 页面/流量联动和可选安全 MCP 工具包；修复任务归档快照查询列错误；新建任务成功后直接进入新工作台，移除旧任务卡片页并保留归档/管理页。
- **1.0.7 修复/新增**：纯 Docker 首次部署不再要求本机 OpenSSL，修复全新库（无数据卷）创建被 Docker 错误终止；`启动.bat` 自动部署 MobSF 并写入配置；Godzilla MCP 随包自动启动/注册；minihunt 自动启动并补齐 requirements 依赖；requirements.txt 改为 UTF-8 BOM 修复中文 Windows pip 解码失败。
- **1.0.5 修复**：1.0.4 的沙箱经 Egress 的 HTTP(S) 请求全部 502（`cmd/vermilion` 漏接 `SetSandboxUpstreamProxy`）。
- **1.0.6 修复**：Windows 首次启动自动准备数据库/config；`启动.bat`/`start.bat` 改为纯 ASCII 并修复批处理解析；`ensure-sandbox.ps1` 在镜像、内置 runner 镜像或安装目录变化时重建容器；沙箱容器带重启策略，首次运行等 `runner.pub` 生成后自动拉起。

### 5.2 LLM 配置与运行稳定性

多模型配置、轮询池、健康检查、熔断与故障转移属于基础能力；项目补充了任务级配置链和运行稳定性增强：

- 任务可调整模型配置顺序，并结合角色绑定和全局配置形成实际调用链；链耗尽和额度阻塞具有界面提示与恢复入口。
- 主 Agent 单轮超时提供兜底和提示，关键后台流程增加 panic 恢复。
- LLM 熔断状态通过单 writer 和有界队列落库，避免数据库卡顿导致后台任务无界堆积。

### 5.3 升级与配置迁移

升级前必须备份 PostgreSQL。二进制升级、配置导入和提示词升级是不同操作，不能用配置导入代替数据库备份。

```bash
# Docker 升级
./update.sh

# 配置导出/导入需要 VERMILION_DB_URL（或 PG* 变量）
export VERMILION_DB_URL='postgres://vermilion:<密码>@127.0.0.1:5432/vermilion?sslmode=disable'
./start.sh export-config ./my-private-export
./start.sh import-config ./my-private-export
```

- 配置迁移支持 19 类业务配置的 JSONL 导出/幂等导入、可选 settings，以及 MCP 本地程序与配置随包迁移；同名配置可能更新，操作前必须备份。
- 系统工具和预置 Agent 已自动播种，正常安装不需要导入配置快照。
- 配置包不迁移 LLM Key；`skills/` 中的自建文件需单独复制。
- 0.1.7 会为拦截规则补充 `tags` / `agents` 字段，并执行 Planner 规则标签和凭据关系等幂等迁移。
- 0.1.8 的数据库 `schemaVersion` 为 7，升级包括 `fallback_action` 与 Guard 逻辑身份归一；仍采用启动期幂等迁移，不能用配置导入替代。
- 版本检查、Release 元数据和更新包来自 `HongkongBoy/vermilion`，更新包保留 SHA256 完整性校验。
- 更新检查失败时，卡片显示后端返回的真实原因（网络失败、GitHub 限流、仓库不可访问或尚未发布正式 Release）；发布新版本需创建正式 Release 并上传 `vermilion-<版本号>.zip` 与 `SHA256SUMS`，仅打 tag 不够。
- `docker compose down` 保留数据；`docker compose down -v` 会删除数据库卷且不可恢复。

### 5.4 任务归档与恢复

基础归档/恢复属于既有能力。当前源码的归档格式为 **v4（0.1.8）**：

- 保存 Sandbox 运行记录、镜像与策略、Bundle/catalog、provisioning、停止证据和产物引用，恢复时不复活旧环境。
- 新二进制兼容读取 v1～v3 旧归档；缺少新增表或字段时走兼容路径。
- 旧二进制不支持 v4，应拒绝读取而不是静默丢弃隔离和停止证据。
- 存在隔离或依赖阻断时不能强行归档；界面可通过 `archive_blocked_by_task_id` 定位阻断来源。

### 5.5 已知边界

- 沙箱隔离与蜜罐识别依赖 Docker Desktop（Linux 容器引擎）与 `docker` CLI；Windows 上容器无 IPv6。部署细节见 §3.2。
- 沙箱基于 Docker 容器，共享内核，不等同于 VM / gVisor 级强隔离；高不可信负载应使用独立虚拟机。
- 蜜罐识别基于可观察行为、多服务交叉证据与 Agent / 人工复核，存在误报与漏报；不代表隐身或可绕过目标防护。
- 启用沙箱的任务必须使用隔离 Runner；Runner 未就绪或沙箱错误时按 fail-closed 处理，不会回退到宿主执行。
- 发布包不含 `config.json`、`data/`、`jwt.key`、LLM Key 或运行数据；升级前备份数据库，并同步替换启动脚本、`sandbox/` 与镜像（见 §5.1.4）。

## 六、附录

### 6.1 版本里程碑

vermilion 自 `0.1.2` 起使用独立版本序列。

| 版本 | 日期 | 主要变化 |
| --- | --- | --- |
| 0.1.2 | 2026-10-30 | 独立版本起点：意图审核、场景/模板、自定义执行器、Finding 后编排、目标执行模式、配置迁移与源码 Docker 构建 |
| 0.1.3 | 2026-11-04 | 内网拓扑图、部署包场景预设 |
| 0.1.4 | 2026-11-05 | Finding 显式派发、证据子图交接、调用持久化与补发；系统工具和预置 Agent 自动播种 |
| 0.1.5 | 2026-11-07 | 首个意图与 Planner 控制、执行终态收紧；主 Agent 超时、熔断队列和 panic 恢复等稳定性修复 |
| 0.1.6 | 2026-11-14 | 自定义执行器自领与 CAS、Planner 控制开关即时生效、双路径互斥修复 |
| 0.1.7 | 2026-11-22 | 全 Agent 轨迹、内外网资产分区、凭据关系、服务明细、规则标签与 Agent 作用域、Planner 数据库正则规则、MCP 匹配修复及独立更新源 |
| 0.1.8 | 2026-11-28 | 场景独立组件、Guard `judge` 与 ask 模型预审、Worker 反蜜罐、沙箱安全生命周期与生产准入、Traffic 私有入口与正文捕获 |
| 1.0.1 | 2026-12-23 | 任务发现状态列对齐、新建任务入口修复、流量按任务归属分组与筛选、发现状态样式统一 |
| 1.0.2 | 2026-12-23 | 默认主题恢复粗野风并迁移旧设置；系统配置页单列；Windows 发布包与本地部署对齐；发布资产命名 `vermilion-<版本>.zip` |
| 1.0.3 | 2026-12-23 | 发布包清理个人配置/运行数据；对话页任务状态实时显示「运行中」；仪表盘左右卡片上下对齐 |
| 1.0.4 | 2026-12-29 | 沙箱隔离 + 蜜罐识别与规避；OWASP ZAP MCP 与 Burp 导出；CTF 场景及 Word 报告；工作台设计 A；流量/对话归属修复 |
| 1.0.5 | 2026-12-29 | 修复沙箱 Egress 全部 502（补回 SetSandboxUpstreamProxy 接线）；ensure-sandbox.ps1 在镜像变化时自动重建容器 |
| 1.0.6 | 2026-12-29 | Windows 一键启动（自动 PostgreSQL + config.json）；修复批处理中文解析与长参数截断；容器挂载目录变化自动重建 |
| 1.0.7 | 2026-12-29 | 纯 Docker 首次部署修复（无本机 OpenSSL、全新库）；MobSF 自动部署/配置；Godzilla MCP 随包自动启动；minihunt 自动启动与依赖补齐；requirements.txt BOM 修复 |
| 1.0.8 | 2026-12-31 | Windows 包纳入 WebFuzz/安全插件；漏洞证据闭环与报告中心；WebFuzz 与可选安全 MCP 工具包；任务归档/新建跳转修复与旧卡片页移除 |

完整新增、修复、迁移和已知限制见 [CHANGELOG.md](CHANGELOG.md)。

## 许可

[AGPL v3](LICENSE)。二次开发组件与第三方组件的版权及许可义务不因修改而消失；具体许可见 LICENSE 与源码文件头部声明。
